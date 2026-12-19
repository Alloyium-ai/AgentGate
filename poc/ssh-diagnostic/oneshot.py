# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
"""One bounded CI report for an isolated, tool-free One-Shot runtime."""
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
from threading import BoundedSemaphore, Lock
import time
from urllib.parse import urlsplit

import ci_status

CONFIG = Path(os.environ.get('CREDENTIALS_DIRECTORY', '/etc/agentgate')) / 'oneshot.json'
ROUTE = re.compile(r'/oneshot/([a-f0-9]{32})/v1/chat/completions')
DOMAIN = b'agentgate.oneshot.report.v1\n'
MODEL = 'oneshot-report'
DECISIONS = {'REVIEW', 'REFRESH', 'INSPECT', 'WAIT', 'INVESTIGATE'}


class Reports:
    """A single worker with a threaded HTTP server. Never reuse a previous
    launch's facts. Claim the request before touching either upstream."""
    def __init__(self):
        self.lock = Lock()
        self.active = self.facts = None

    def status(self, config, window):
        with self.lock:
            if self.active == window:
                raise ValueError('status already read')
            self.active, self.facts = window, None
            data = ci_status.fetch(config, window)
            self.facts = {k: v for k, v in data.items() if k != 'commit'}
            return data

    def consume(self, window, body):
        if (not isinstance(body, dict) or body.get('model') != MODEL or body.get('stream') is not True
                or body.get('tools') or body.get('functions')):
            raise ValueError('expected a tool-free streamed report')
        messages = body['messages']
        if (not isinstance(messages, list) or len(messages) not in (1, 2)
                or (len(messages) == 2 and messages[0]['role'] not in ('system', 'developer'))
                or messages[-1]['role'] != 'user'):
            raise ValueError('expected one user task')
        task = messages[-1]['content']
        if isinstance(task, list) and len(task) == 1 and task[0]['type'] == 'text':
            task = task[0]['text']
        with self.lock:
            if self.active != window or self.facts is None or task != prompt(self.facts):
                raise ValueError('report task differs')
            facts, self.facts = self.facts, None
            return facts


def prompt(facts):
    return 'CI report\n' + json.dumps(facts, sort_keys=True, separators=(',', ':'))


def decide(config, window, facts):
    """Never send client headers, prompts, identifiers or URLs to inference."""
    url = urlsplit(config['control'])
    addr = ipaddress.IPv4Address(url.hostname)
    if (url.scheme != 'https' or url.path not in ('', '/') or url.username is not None or url.password is not None
            or url.query or url.fragment or not any(addr in ipaddress.ip_network(subnet)
            for subnet in ('192.168.0.0/16', '172.16.0.0/12', '10.0.0.0/8'))
            or not re.fullmatch('[a-f0-9]{64}', config['relay_key'])):
        raise ValueError('invalid control binding')
    payload = json.dumps(dict(launch=window['launch'], commit=window['commit'], facts=facts)).encode()
    mac = hmac.digest(bytes.fromhex(config['relay_key']), DOMAIN + payload, 'sha256').hex()
    context = ssl.create_default_context(cafile=config['ca_file'])
    remaining = (window['deadline'] - time.monotonic_ns()) / 1e9
    if remaining < 1:
        raise ValueError('report window closed')
    upstream = http.client.HTTPSConnection(str(addr), url.port, timeout=min(40, remaining), context=context)
    try:
        upstream.request('POST', '/api/v1/oneshot/report', payload,
                         {'Content-Type': 'application/json', 'X-AgentGate-Report': mac})
        response = upstream.getresponse()
        if response.status != 200 or response.headers.get_content_type() != 'application/json':
            raise ValueError('decision unavailable')
        data = json.loads(response.read(257))
        if set(data) != {'decision'} or data['decision'] not in DECISIONS:
            raise ValueError('invalid model decision')
        return data['decision']
    finally:
        upstream.close()


def stream(decision):
    """Only a validated decision code reaches the OpenAI streaming client."""
    def chunk(delta, finish=None):
        data = dict(id='chatcmpl-report', object='chat.completion.chunk', created=int(time.time()),
                    model=MODEL, choices=[dict(index=0, delta=delta, finish_reason=finish)])
        return ('data: ' + json.dumps(data) + '\n\n').encode()
    return (chunk(dict(role='assistant', content=decision)) + chunk({}, 'stop') + b'data: [DONE]\n\n')


REPORTS = Reports()
IN_FLIGHT = BoundedSemaphore(1)


def serve(handler, config_path=CONFIG, reports=REPORTS):
    """Private guest handler. The HTTP server must not log headers or bodies."""
    if not IN_FLIGHT.acquire(blocking=False):
        handler.close_connection = True
        handler.send_response(403)
        handler.send_header('Content-Length', '0')
        handler.send_header('Connection', 'close')
        handler.end_headers()
        return
    try:
        _respond(handler, config_path, reports)
    finally:
        IN_FLIGHT.release()


def _respond(handler, config_path, reports):
    try:
        status_read = handler.command == 'GET' and handler.path == '/oneshot/status'
        route = ROUTE.fullmatch(handler.path)
        if not status_read and (not route or handler.command != 'POST'):
            raise ValueError('invalid report path')
        peer = (handler.client_address[0], handler.headers.get('X-AgentGate-Launch') if status_read else route[1])
        window = ci_status.current_window(*peer, report=True)
        config = json.loads(config_path.read_text())
        if config['image'] != window['image']:
            raise ValueError('unapproved report image')
        if status_read:
            response = json.dumps(reports.status(config, window)).encode()
            mime = 'application/json'
        else:
            if (handler.headers.get('Transfer-Encoding') is not None or len(handler.headers.get_all('Content-Length', [])) != 1
                    or handler.headers.get_content_type() != 'application/json'):
                raise ValueError('invalid framing')
            size = int(handler.headers['Content-Length'])
            if not 0 < size <= 32768:
                raise ValueError('invalid length')
            handler.connection.settimeout(5)
            facts = reports.consume(window, json.loads(handler.rfile.read(size)))
            if ci_status.current_window(*peer, report=True) != window:
                raise ValueError('report window changed')
            response, mime = stream(decide(config, window, facts)), 'text/event-stream'
        if ci_status.current_window(*peer, report=True) != window:
            raise ValueError('report window closed')
        status = 200
    except Exception:
        status, response, mime = 403, b'{}', 'application/json'
    handler.close_connection = True
    handler.send_response(status)
    handler.send_header('Connection', 'close')
    handler.send_header('Content-Type', mime)
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('Content-Length', str(len(response)))
    handler.end_headers()
    handler.wfile.write(response)
