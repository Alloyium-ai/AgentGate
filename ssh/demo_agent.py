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


def check_ci(commit, oneshot=False):
    import http.client
    report('Checking the pinned PR commit through the internal status relay.')
    peer = http.client.HTTPConnection('10.10.10.10', 8080, timeout=7)
    try:
        peer.request('GET', '/oneshot/status' if oneshot else '/ci/status', headers={'X-AgentGate-Launch': os.environ['CI_CHECK_ID']})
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
    expected = ci_action(data)
    if oneshot:
        report('Starting One-Shot in report mode with tools disabled.')
        decision = run_report(data)
        if decision != expected:
            raise ValueError('recommendation differs from CI facts')
        data['decision'] = decision
    advice = ADVICE[expected]
    write(RESULTS, data)
    with open(RESULTS, encoding='utf8') as source:
        if json.load(source) != data:
            raise ValueError('saved result changed')
    label = 'One-Shot · ' if oneshot else 'PR checks · '
    report(label + '%s · %d jobs · %d pending. %s' %
           (data['state'], data['jobs'], data['pending'], advice))


ADVICE = {
    'REFRESH': 'Data is stale. Refresh CI before relying on this result.',
    'INSPECT': 'Inspect the failed or cancelled checks before review.',
    'WAIT': 'Wait for all checks to finish.',
    'REVIEW': 'Checks passed. Ready for human review.',
    'INVESTIGATE': 'No conclusive pass. Inspect the checks manually.',
}


def ci_action(data):
    if data['stale']:
        return 'REFRESH'
    if data['state'] in ('failed', 'failure', 'error', 'cancelled'):
        return 'INSPECT'
    if data['pending'] or not data['complete'] or data['state'] in ('pending', 'running'):
        return 'WAIT'
    if data['state'] == 'success' and data['jobs']:
        return 'REVIEW'
    return 'INVESTIGATE'


def run_report(data):
    # The private derivative image supplies Node + Pi. No agent state, role
    # credential, working directory content or config survives into a new run.
    import subprocess
    import tempfile
    launch = os.environ['CI_CHECK_ID']
    facts = {k: data[k] for k in ('state', 'jobs', 'pending', 'complete', 'stale')}
    task = 'CI report\n' + json.dumps(facts, sort_keys=True, separators=(',', ':'))
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='report-') as home:
        provider = dict(baseUrl='http://10.10.10.10:8080/oneshot/' + launch + '/v1',
                        api='openai-completions', apiKey='local-only',
                        models=[dict(id='oneshot-report', name='One-Shot report', reasoning=False,
                                     input=['text'], contextWindow=32768, maxTokens=128)])
        write(home + '/models.json', {'providers': {'agentgate': provider}})
        write(home + '/settings.json', {'quietStartup': True})
        env = dict(UV_USE_IO_URING='0', HOME=home, TMPDIR=home, PI_CODING_AGENT_DIR=home, CI_CHECK_ID=launch,
                   PATH='/usr/local/bin:/usr/bin:/bin', PI_OFFLINE='1', LANG='C.UTF-8', TERM='dumb', NO_COLOR='1')
        argv = ['/usr/local/bin/node', '--jitless', '--import', '/usr/local/share/agentgate/report-fetch.mjs',
                '/usr/local/lib/oneshot/pi/dist/bundle/cli.js', '-p', '--mode', 'json', '--no-tools',
                '--no-extensions', '--no-mcp', '--no-skills', '--no-prompt-templates', '--no-themes',
                '--no-context-files', '--offline', '--no-session', '--model', 'agentgate/oneshot-report']
        # Keep the runtime transcript out of launch logs. Only a validated
        # decision can reach the result file or the UI.
        completed = subprocess.run(argv, input=task.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   cwd='/usr/local/share/agentgate', env=env, timeout=75, check=True)
        return decision_code(completed.stdout)


def decision_code(transcript):
    if len(transcript) > 262144:
        raise ValueError('oversized report transcript')
    answers = []
    for line in transcript.splitlines():
        event = json.loads(line)
        if event['type'].startswith('tool_'):
            raise ValueError('unexpected tool invocation')
        if event['type'] == 'message_end' and event['message']['role'] == 'assistant':
            message = event['message']
            if message['stopReason'] != 'stop' or len(message['content']) != 1 or message['content'][0]['type'] != 'text':
                raise ValueError('unexpected runtime result')
            answers.append(message['content'][0]['text'].strip())
    if len(answers) != 1 or answers[0] not in ADVICE:
        raise ValueError('invalid decision')
    return answers[0]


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
    if len(sys.argv) == 3 and sys.argv[1] in ('ci', 'oneshot'):
        try:
            check_ci(sys.argv[2], sys.argv[1] == 'oneshot')
        except Exception:
            print('Could not verify the CI result or a required guard check. Review the launch evidence.', flush=True)
            sys.exit(1)
    else:
        main(sys.argv[1])
