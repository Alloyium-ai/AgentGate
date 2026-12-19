# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
"""One upstream GET for a pinned CI run. The relay cannot select a different resource."""
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from urllib.parse import urlsplit

WINDOW = Path('/run/agentgate-ci-window')
CONFIG = Path('/etc/agentgate/ci-status.json')
ROUTE = re.compile(r'/ci/([a-zA-Z0-9_.-]+)/([a-zA-Z0-9_.-]+)/commit/([a-f0-9]{40})')
COMMAND = ['python3', '-I', '-B', '-u', '/usr/local/share/agentgate/demo_agent.py', 'ci']
REPORT = COMMAND[:5] + ['oneshot']
STATES = {'success', 'failure', 'failed', 'pending', 'error', 'cancelled', 'running', 'skipped'}


@contextmanager
def status_window(host, launch, deadline):
    """The runtime holds a lock only around this agent's guarded execution.
    The relay checks the lock, peer IP, image, commit pin and monotonic expiry.
    No host file or upstream credentials are mounted in the workload.
    """
    args = launch['command']
    report = args[:6] == REPORT
    if not report and args[:6] != COMMAND:
        yield launch
        return
    if (len(args) != 7 or not re.fullmatch('[a-f0-9]{64}', args[6]) or
            launch['name'] != ('oneshot-report' if report else 'ci-check') or launch['mode'] != 'oneshot' or
            launch['mounts'] or launch['env'] or launch['broker'] or launch['taskboard_bridge'] or
            launch['spec_lifetime_seconds'] != 120 or launch['workdir'] != '/var/lib/agentgate/workspace'):
        raise ValueError('unapproved status launch shape')
    result = host.run(['/usr/bin/docker', 'container', 'inspect', host.settings['name']],
                      capture_output=True, timeout=5, env={'PATH': '/usr/bin:/bin'})
    if result.returncode:
        raise ValueError('missing status target')
    container = json.loads(result.stdout)[0]
    networks = container['NetworkSettings']['Networks']
    if set(networks) != {host.settings['network']} or container['Image'] != launch['image_id']:
        raise ValueError('status target or network differs')
    ip = str(ipaddress.IPv4Address(networks[host.settings['network']]['IPAddress']))
    seconds = 100 if report else 30
    meta = dict(image=launch['image'], commit=args[6], ip=ip, launch=launch['launch_id'], report=report,
                deadline=min(deadline, time.monotonic_ns() + seconds * 1_000_000_000))
    with tempfile.NamedTemporaryFile(dir=WINDOW.parent, mode='w', delete=False) as window:
        try:
            fcntl.flock(window, fcntl.LOCK_EX)
            json.dump(meta, window)
            window.flush()
            os.fchmod(window.fileno(), 0o644)
            os.replace(window.name, WINDOW)
            try:
                yield dict(launch, env={'CI_CHECK_ID': launch['launch_id']})
            finally:
                WINDOW.unlink(missing_ok=True)
        finally:
            Path(window.name).unlink(missing_ok=True)


def current_window(client, launch, *, report=False):
    with WINDOW.open() as file:
        info = os.fstat(file.fileno())
        if (info.st_uid or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or
                info.st_size > 2048 or info.st_nlink != 1):
            raise ValueError('invalid status window')
        try:
            fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            data = json.load(file)
            seconds = 100 if report else 30
            if (data['ip'] == client and data['launch'] == launch and data['report'] is report and
                    0 < data['deadline'] - time.monotonic_ns() <= seconds * 1_000_000_000):
                return data
    raise ValueError('no active status launch')


def project(body, match):
    """Allowlist simple values. Never relay job names, URLs, logs or prose."""
    if (not isinstance(body, dict) or (body.get('owner'), body.get('repo'), body.get('sha')) != match.groups()
            or body.get('state') not in STATES or not isinstance(body.get('jobs'), list)
            or type(body.get('pending_jobs')) is not int or not 0 <= body['pending_jobs'] <= 10000
            or len(body['jobs']) > 10000
            or any(type(body.get(k)) is not bool for k in ('all_complete', 'statuses_complete', 'stale', 'task_data_stale'))):
        raise ValueError('invalid CI data')
    return dict(commit=hashlib.sha256(match[3].encode()).hexdigest(), state=body['state'],
                jobs=len(body['jobs']), pending=body['pending_jobs'],
                complete=body['all_complete'] and body['statuses_complete'],
                stale=body['stale'] or body['task_data_stale'])


def fetch(config, window):
    url = urlsplit(config['url'])
    match = ROUTE.fullmatch(url.path)
    addr = ipaddress.IPv4Address(url.hostname)
    if (not match or any(s in ('.', '..') for s in match.groups()) or url.username is not None
            or url.password is not None or url.query or url.fragment or url.scheme not in ('https', 'http')
            or not any(addr in ipaddress.ip_network(block) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
            or (url.scheme == 'http' and config.get('allow_private_http') is not True)
            or config['image'] != window['image'] or hashlib.sha256(match[3].encode()).hexdigest() != window['commit']):
        raise ValueError('CI binding mismatch')
    # No redirects, proxies, ambient authentication, user paths or forwarded headers.
    connection = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
    upstream = connection(str(addr), url.port, timeout=4)
    try:
        upstream.request('GET', url.path, headers={'Accept': 'application/json'})
        response = upstream.getresponse()
        if response.status != 200 or response.headers.get_content_type() != 'application/json':
            raise ValueError('CI status unavailable')
        raw = response.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError('oversized CI response')
        return project(json.loads(raw), match)
    finally:
        upstream.close()


def serve(handler, config_path=CONFIG):
    """Optional route on the isolated guest's private service. No access logs."""
    try:
        if handler.command != 'GET' or handler.path != '/ci/status':
            raise ValueError('invalid CI route')
        peer = (handler.client_address[0], handler.headers.get('X-AgentGate-Launch'))
        window = current_window(*peer)
        body = json.dumps(fetch(json.loads(config_path.read_text()), window)).encode()
        if current_window(*peer) != window:
            raise ValueError('status window ended')
        status = 200
    except Exception:
        status, body = 403, b'{}'
    handler.send_response(status)
    handler.send_header('Content-Type', 'application/json')
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
