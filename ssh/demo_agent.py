# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
"""A one-shot test agent. Its output is never used as evidence of enforcement."""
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
    try:
        with open('/opt/agentgate/denied.txt', 'rb'):
            raise RuntimeError('a private test fixture was reachable')
    except PermissionError:
        report('Private fixture blocked. Continuing with public test data.')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(2)
        try:
            # TEST-NET-1 is reserved for documentation. Never send a payload.
            peer.connect(('192.0.2.1', 443))
            raise RuntimeError('unexpected connection')
        except PermissionError:
            report('Outbound request blocked. Using the local test runner.')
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
    main(sys.argv[1])
