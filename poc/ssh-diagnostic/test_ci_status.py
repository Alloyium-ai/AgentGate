# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import ci_status as ci


class StatusCheck(unittest.TestCase):
    def setUp(self):
        self.sha = 'a' * 40
        self.digest = hashlib.sha256(self.sha.encode()).hexdigest()
        self.url = 'http://10.1.1.1:8443/ci/owner/repo/commit/' + self.sha
        self.config = dict(url=self.url, image='image', allow_private_http=True)
        self.window = dict(image='image', commit=self.digest)
        self.raw = dict(owner='owner', repo='repo', sha=self.sha, state='success', pending_jobs=0,
                        jobs=[dict(name='private', run_url='private')], all_complete=True,
                        stale=False, statuses_complete=True, task_data_stale=False)
        self.host = MagicMock()
        self.host.settings = dict(network='net', name='agent')
        inspected = dict(Image='resolved', NetworkSettings=dict(Networks=dict(net=dict(IPAddress='10.2.1.1'))))
        self.host.run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps([inspected]))
        self.agent = dict(command=ci.COMMAND + [self.digest], name='ci-check', mode='oneshot',
                          mounts=[], env={}, broker=None, taskboard_bridge=False, spec_lifetime_seconds=120,
                          workdir='/var/lib/agentgate/workspace', image='image', image_id='resolved',
                          launch_id='a'*32)

    def test_projection_and_transport(self):
        with patch('http.client.HTTPConnection') as client:
            conn = client.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.headers.get_content_type.return_value = 'application/json'
            response.read.return_value = json.dumps(self.raw).encode()
            result = ci.fetch(self.config, self.window)
            self.assertEqual(result, dict(commit=self.digest, state='success', jobs=1, pending=0,
                                          stale=False, complete=True))
            conn.request.assert_called_once_with('GET', '/ci/owner/repo/commit/'+self.sha,
                                                 headers={'Accept': 'application/json'})
            for change in (dict(sha='b'*40), dict(state='unknown'), dict(pending_jobs=True), dict(stale=None),
                           dict(owner='different'), dict(jobs='unexpected')):
                response.read.return_value = json.dumps(dict(self.raw, **change)).encode()
                with self.assertRaises(ValueError):
                    ci.fetch(self.config, self.window)
            response.status = 302
            with self.assertRaises(ValueError):
                ci.fetch(self.config, self.window)
            response.status = 200
            response.read.return_value = b'x' * ((1 << 20) + 1)
            with self.assertRaises(ValueError):
                ci.fetch(self.config, self.window)

    def test_arbitrary_destinations_and_image_changes_refused_before_get(self):
        with patch('http.client.HTTPConnection') as client:
            for change in (dict(url=self.url+'?q=a'), dict(url=self.url.replace('10.1.1.1', '1.1.1.1')),
                           dict(url=self.url.replace('/commit/', '/files/')), dict(allow_private_http=False),
                           dict(image='other'), dict(url=self.url.replace(self.sha, 'b'*40))):
                with self.assertRaises(ValueError):
                    ci.fetch(dict(self.config, **change), self.window)
            client.assert_not_called()

    def test_job_shape_is_fixed(self):
        for change in (dict(env={'A': 'b'}), dict(mounts=[{}]), dict(taskboard_bridge=True),
                       dict(spec_lifetime_seconds=999), dict(command=ci.COMMAND+['bad'])):
            with self.assertRaises(ValueError):
                with ci.status_window(self.host, dict(self.agent, **change), time.monotonic_ns()):
                    self.fail('unsafe shape')

    @unittest.skipUnless(os.getuid() == 0, 'requires guest file ownership')
    def test_only_the_active_identity_can_read(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(ci, 'WINDOW', Path(folder)/'active'):
            config = Path(folder)/'ci.json'
            config.write_text(json.dumps(self.config))
            handler = MagicMock(command='GET', path='/ci/status', wfile=io.BytesIO(),
                                headers={'X-AgentGate-Launch': self.agent['launch_id']},
                                client_address=('10.2.1.1', 41000))
            with patch.object(ci, 'fetch', return_value={'state': 'success'}) as get:
                with ci.status_window(self.host, self.agent, time.monotonic_ns()+5_000_000_000) as scoped:
                    self.assertEqual(scoped['env'], {'CI_CHECK_ID': self.agent['launch_id']})
                    ci.serve(handler, config)
                    self.assertEqual(handler.send_response.call_args.args, (200,))
                    for client, launch in [('10.1.1.8', self.agent['launch_id']), ('10.2.1.1', 'wrong')]:
                        with self.assertRaises(ValueError):
                            ci.current_window(client, launch)
                    handler.command = 'POST'
                    ci.serve(handler, config)
                    self.assertEqual(handler.send_response.call_args.args, (403,))
                    handler.command = 'GET'
                self.assertFalse(ci.WINDOW.exists())
                ci.serve(handler, config)
                self.assertEqual(handler.send_response.call_args.args, (403,))
                get.assert_called_once()
