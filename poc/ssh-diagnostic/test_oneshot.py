# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from email.message import Message

import ci_status as ci
import oneshot as report


class OneShot(unittest.TestCase):
    def setUp(self):
        self.key = 'ab' * 32
        self.launch = 'a' * 32
        self.commit = 'c' * 64
        self.config = dict(image='reviewed', control='https://10.1.2.3:9443', ca_file='ca', relay_key=self.key)
        self.window = dict(image='reviewed', commit=self.commit, launch=self.launch, report=True,
                           ip='10.2.1.1', deadline=time.monotonic_ns()+80_000_000_000)
        self.facts = dict(state='success', jobs=5, pending=0, complete=True, stale=False)
        self.task = report.prompt(self.facts)
        self.body = dict(model=report.MODEL, stream=True, messages=[dict(role='user', content=self.task)])

    def test_projection_cannot_be_edited_or_reused(self):
        reports = report.Reports()
        with patch.object(ci, 'fetch', return_value=dict(self.facts, commit=self.commit)) as get:
            with self.assertRaises(ValueError):
                reports.consume(self.window, self.body)
            reports.status(self.config, self.window)
            with self.assertRaises(ValueError):
                reports.status(self.config, self.window)
            for change in (dict(model='other'), dict(tools=['read']), dict(stream=False),
                           dict(messages=[dict(role='user', content='unapproved')]),
                           dict(messages=[dict(role='assistant', content=self.task)])):
                with self.assertRaises(ValueError):
                    reports.consume(self.window, dict(self.body, **change))
            with self.assertRaises(ValueError):
                reports.consume(dict(self.window, launch='b'*32), self.body)
            self.assertEqual(reports.consume(self.window, self.body), self.facts)
            with self.assertRaises(ValueError):
                reports.consume(self.window, self.body)
            get.assert_called_once()

    def test_request_is_authenticated_and_destination_is_fixed(self):
        with patch('ssl.create_default_context') as tls, patch('http.client.HTTPSConnection') as client:
            conn = client.return_value
            resp = conn.getresponse.return_value
            resp.status = 200
            resp.headers.get_content_type.return_value = 'application/json'
            resp.read.return_value = b'{"decision":"REVIEW"}'
            self.assertEqual(report.decide(self.config, self.window, self.facts), 'REVIEW')
            tls.assert_called_once_with(cafile='ca')
            client.assert_called_once_with('10.1.2.3', 9443, timeout=40, context=tls.return_value)
            method, path, data, headers = conn.request.call_args.args
            self.assertEqual((method, path), ('POST', '/api/v1/oneshot/report'))
            self.assertEqual(json.loads(data), dict(launch=self.launch, commit=self.commit, facts=self.facts))
            tag = hmac.new(bytes.fromhex(self.key), b'agentgate.oneshot.report.v1\n' + data, hashlib.sha256)
            self.assertEqual(headers, {'Content-Type': 'application/json', 'X-AgentGate-Report': tag.hexdigest()})
            for bad in (b'{"decision":"REVIEW","text":"x"}', b'{"decision":"other"}'):
                resp.read.return_value = bad
                with self.assertRaises(ValueError):
                    report.decide(self.config, self.window, self.facts)
            client.reset_mock()
            for bad in ('http://10.1.2.3', 'https://10.1.2.3/a', 'https://1.1.1.1', 'https://user@10.1.2.3'):
                with self.assertRaises(ValueError):
                    report.decide(dict(self.config, control=bad), self.window, self.facts)
            client.assert_not_called()

    @unittest.skipUnless(os.getuid() == 0, 'requires guest file ownership')
    def test_report_isolation_and_relay(self):
        host = MagicMock()
        host.settings = dict(network='net', name='agent')
        inspected = dict(Image='resolved', NetworkSettings=dict(Networks=dict(net=dict(IPAddress=self.window['ip']))))
        host.run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps([inspected]))
        agent = dict(command=ci.REPORT + [self.commit], name='oneshot-report', mode='oneshot', mounts=[], env={},
                     broker=None, taskboard_bridge=False, spec_lifetime_seconds=120, workdir='/var/lib/agentgate/workspace',
                     image='reviewed', image_id='resolved', launch_id=self.launch)
        path = '/oneshot/'+self.launch+'/v1/chat/completions'
        with tempfile.TemporaryDirectory() as tmp, patch.object(ci, 'WINDOW', Path(tmp)/'window'):
            config = Path(tmp)/'report'
            config.write_text(json.dumps(self.config))
            reports = report.Reports()

            def request(method, url, want):
                raw = json.dumps(self.body).encode()
                headers = Message()
                headers['Content-Length'] = str(len(raw))
                headers['Content-Type'] = 'application/json'
                headers['X-AgentGate-Launch'] = self.launch
                handler = MagicMock(command=method, path=url, wfile=io.BytesIO(), rfile=io.BytesIO(raw), headers=headers,
                                    client_address=(self.window['ip'], 41000))
                report.serve(handler, config, reports)
                self.assertEqual(handler.send_response.call_args.args, (want,))
                return handler.wfile.getvalue()

            with patch.object(ci, 'fetch', return_value=dict(self.facts, commit=self.commit)) as get, \
                    patch.object(report, 'decide', return_value='REVIEW') as model:
                request('GET', '/oneshot/status', 403)
                with ci.status_window(host, agent, self.window['deadline']) as scoped:
                    self.assertEqual(scoped['env'], {'CI_CHECK_ID': self.launch})
                    with self.assertRaises(ValueError):
                        ci.current_window(self.window['ip'], self.launch)
                    request('POST', path, 403)
                    request('GET', '/oneshot/status', 200)
                    request('POST', path.replace(self.launch, 'e'*32), 403)
                    stream = request('POST', path, 200)
                    self.assertIn(b'REVIEW', stream)
                    self.assertTrue(stream.endswith(b'data: [DONE]\n\n'))
                    request('POST', path, 403)
                request('POST', path, 403)
                get.assert_called_once()
                model.assert_called_once()
                self.assertFalse(ci.WINDOW.exists())
