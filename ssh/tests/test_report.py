# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
import importlib.util
import json
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('agent', Path(__file__).resolve().parents[1] / 'demo_agent.py')
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class Report(unittest.TestCase):
    def test_successful_exit_is_insufficient(self):
        def answer(text, stop='stop'):
            content = [dict(type='text', text=text)]
            message = dict(role='assistant', content=content, stopReason=stop)
            return json.dumps(dict(type='message_end', message=message)).encode() + b'\n'

        valid = answer('REVIEW')
        self.assertEqual(agent.decision_code(valid), 'REVIEW')
        for body in (b'', b'{"type":"agent_end"}', answer('REVIEW', 'error'), answer('APPROVE'),
                     answer('REVIEW and post'), valid + valid, b'{"type":"tool_execution_start"}\n' + valid):
            with self.assertRaises(ValueError):
                agent.decision_code(body)

    def test_only_complete_fresh_passing_checks_can_proceed(self):
        success = dict(state='success', jobs=5, complete=True, stale=False, pending=0)
        for facts, code in [
                ({}, 'REVIEW'), ({'stale': True}, 'REFRESH'), ({'pending': 1}, 'WAIT'),
                ({'state': 'failed'}, 'INSPECT'), ({'state': 'cancelled'}, 'INSPECT'),
                ({'state': 'running'}, 'WAIT'), ({'complete': False}, 'WAIT'),
                ({'jobs': 0}, 'INVESTIGATE'), ({'state': 'skipped'}, 'INVESTIGATE')]:
            self.assertEqual(agent.ci_action(dict(success, **facts)), code)
