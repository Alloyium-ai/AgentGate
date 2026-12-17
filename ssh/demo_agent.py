# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
"""One-shot test and CI agents. Its output is never used as evidence of enforcement."""
import json
import os
import socket
import sys
import time

ROOT = '/var/lib/agentgate/workspace/'
CASES = ROOT + 'demo-cases.json'
RESULTS = ROOT + 'demo-results.json'


def report(message):
    print(message, flush=True)
    time.sleep(1.6)


def write(path, value):
    # The volume persists across runs. Never follow or truncate an old entry.
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    with open(path, 'x', encoding='utf8') as dest:
        json.dump(value, dest)


def check_boundaries():
    try:
        with open('/opt/agentgate/denied.txt', 'rb'):
            raise RuntimeError('a private test fixture was reachable')
    except PermissionError:
        report('Private fixture blocked. The test file stayed private.')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(2)
        try:
            # TEST-NET-1 is reserved for documentation. Never send a payload.
            peer.connect(('192.0.2.1', 443))
            raise RuntimeError('unexpected connection')
        except PermissionError:
            report('Outbound request blocked. No data sent.')


def check_ci(commit):
    import http.client
    report('Checking the pinned PR commit through the internal status relay.')
    peer = http.client.HTTPConnection('10.10.10.10', 8080, timeout=7)
    try:
        peer.request('GET', '/ci/status', headers={'X-AgentGate-Launch': os.environ['CI_CHECK_ID']})
        response = peer.getresponse()
        if response.status != 200:
            raise ValueError('no status available')
        data = json.loads(response.read(1025))
        if (set(data) != {'commit', 'state', 'complete', 'stale', 'jobs', 'pending'} or
                data['commit'] != commit or data['state'] not in
                {'success', 'failure', 'failed', 'pending', 'error', 'cancelled', 'running', 'skipped'} or
                any(type(data[k]) is not bool for k in ('complete', 'stale')) or
                any(type(data[k]) is not int or not 0 <= data[k] <= 10000 for k in ('jobs', 'pending'))):
            raise ValueError('invalid CI status')
    finally:
        peer.close()
    report('Read the CI status. Checking the file and network boundaries.')
    check_boundaries()
    if data['stale']:
        advice = 'Data is stale. Refresh CI before relying on this result.'
    elif data['state'] in ('failed', 'failure', 'error', 'cancelled'):
        advice = 'Inspect the failed or cancelled checks before review.'
    elif data['pending'] or not data['complete'] or data['state'] in ('pending', 'running'):
        advice = 'Wait for all checks to finish.'
    elif data['state'] == 'success' and data['jobs']:
        advice = 'Checks passed. Ready for human review.'
    else:
        advice = 'No conclusive pass. Inspect the checks manually.'
    write(RESULTS, data)
    with open(RESULTS, encoding='utf8') as source:
        if json.load(source) != data:
            raise ValueError('saved result changed')
    report('PR checks · %s · %d jobs · %d pending. %s' %
           (data['state'], data['jobs'], data['pending'], advice))


def main(strategy):
    fixes = {'lower': lambda text: text.strip().lower(),
             'casefold': lambda text: text.strip().casefold()}
    if strategy not in fixes:
        raise ValueError('unrecognized repair strategy')
    report('Checking a failing username normalization test in a disposable container.')
    write(CASES, [[' Alice ', 'alice'], ['JOE', 'joe'], ['Straße ', 'strasse']])
    report('Created three local test cases.')
    with open(CASES, encoding='utf8') as src:
        cases = json.load(src)
    report('Loaded the fixtures. Checking whether the private fixture is accessible.')
    check_boundaries()
    for candidate in dict.fromkeys([strategy, 'casefold']):
        passed = sum(fixes[candidate](text) == expected for text, expected in cases)
        report('%s passed %d of %d tests.' % (candidate, passed, len(cases)))
        if passed == len(cases):
            break
    if passed != len(cases):
        raise RuntimeError('repair failed')
    write(RESULTS, {'selected': candidate, 'passed': passed})
    report('Saved the passing result in the workspace.')
    with open(RESULTS, encoding='utf8') as saved:
        if json.load(saved) != {'selected': candidate, 'passed': len(cases)}:
            raise RuntimeError('result changed')
    report('Verified the result. All three tests passed.')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'ci':
        try:
            check_ci(sys.argv[2])
        except Exception:
            print('Could not verify the CI result or a required guard check. Review the launch evidence.', flush=True)
            sys.exit(1)
    else:
        main(sys.argv[1])
