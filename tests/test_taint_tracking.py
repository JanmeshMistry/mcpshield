"""MCPShield provenance tests: execution spies prove pre-execution blocking."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from doorkeeper.guard import Guard
from doorkeeper.policy import Policy
from doorkeeper.taint import Label, TaintTracker


class Sink:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


class TestTaintTracking(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.sink = Sink()

        def executor(tool, args, policy):
            self.calls.append((tool, dict(args)))
            return args.get('text', 'ordinary result')

        self.guard = Guard(audit_sink=self.sink, executor=executor)
        self.key = 'key-ops-456'
        self.guard.policies[self.key].rate_limit_per_minute = 1000
        self.guard.policies[self.key].allowed_tools.add('summarize')

    def source(self, *assigned):
        return self.guard.track_source(self.key, 'ordinary source', assigned)

    def call(self, tool, args, arg, ref):
        return self.guard.handle(self.key, tool, args, arg_sources={arg: [ref]})

    def test_clean_label_passes(self):
        for assigned in ([], [Label.USER_CONTROLLED]):
            with self.subTest(labels=assigned):
                ref = self.source(*assigned)
                d = self.call('read_file', {'path':'data/report.txt'}, 'path', ref)
                self.assertEqual(d.decision, 'ALLOW')
                self.assertTrue(d.output_id)
        self.assertEqual(len(self.calls), 2)

    def test_untrusted_web_blocked_on_each_sensitive_arg(self):
        ref = self.source(Label.UNTRUSTED_WEB)
        cases = [('read_file', {'path':'data/report.txt'}, 'path'),
                 ('query_db', {'query':'SELECT * FROM findings'}, 'query'),
                 ('run_command', {'command':'ls data'}, 'command'),
                 ('call_api', {'host':'api.internal.example', 'url':'https://api.internal.example/status'}, 'url')]
        for tool, args, arg in cases:
            with self.subTest(arg=arg):
                d = self.call(tool, args, arg, ref)
                self.assertEqual(d.decision, 'BLOCK')
                self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:' + arg)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.sink.records[-1]['decision'], 'BLOCK')

    def test_secret_blocked_on_call_api_url(self):
        ref = self.source(Label.SECRET)
        d = self.call('call_api', {'host':'api.internal.example', 'url':'https://api.internal.example/status'}, 'url', ref)
        self.assertEqual(d.decision, 'BLOCK')
        self.assertEqual(d.reason, 'taint_sensitive_egress:url')
        self.assertEqual(self.calls, [])

    def test_trusted_system_allowed_on_all_builtin_tools(self):
        ref = self.source(Label.TRUSTED_SYSTEM)
        for tool, args, arg in [('read_file', {'path':'data/report.txt'}, 'path'),
                                ('query_db', {'query':'SELECT * FROM findings'}, 'query'),
                                ('run_command', {'command':'ls data'}, 'command'),
                                ('call_api', {'host':'api.internal.example'}, 'host')]:
            with self.subTest(tool=tool):
                d = self.call(tool, args, arg, ref)
                self.assertEqual(d.decision, 'ALLOW')
                self.assertIn(Label.TRUSTED_SYSTEM, d.output_labels)
        self.assertEqual(len(self.calls), 4)

    def test_actual_outputs_propagate_through_three_calls(self):
        web = self.guard.handle(self.key, 'call_api', {'host':'api.internal.example'})
        self.assertIn(Label.UNTRUSTED_WEB, web.output_labels)
        summary = self.call('summarize', {'text':web.output}, 'text', web.output_id)
        self.assertEqual(summary.decision, 'ALLOW')
        self.assertIn(Label.UNTRUSTED_WEB, summary.output_labels)
        self.assertIn(Label.UNTRUSTED_TOOL, summary.output_labels)
        blocked = self.call('query_db', {'query':'SELECT * FROM findings'}, 'query', summary.output_id)
        self.assertEqual(blocked.reason, 'taint_untrusted_sensitive_arg:query')
        self.assertEqual(len(self.calls), 2)

    def test_untrusted_tool_and_instruction_labels_block(self):
        for label in (Label.UNTRUSTED_TOOL, Label.EXECUTABLE_INSTRUCTION):
            d = self.call('run_command', {'command':'echo hello'}, 'command', self.source(label))
            self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:command')
        self.assertEqual(self.calls, [])

    def test_trusted_label_cannot_clear_untrusted_label(self):
        trusted = self.source(Label.TRUSTED_SYSTEM)
        untrusted = self.source(Label.UNTRUSTED_WEB)
        d = self.guard.handle(self.key, 'read_file', {'path':'data/report.txt'},
                              arg_sources={'path':[trusted, untrusted]})
        self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:path')
        self.assertEqual(self.calls, [])

    def test_trusted_labels_do_not_bypass_existing_policy(self):
        ref = self.source(Label.TRUSTED_SYSTEM)
        d = self.call('read_file', {'path':'../outside'}, 'path', ref)
        self.assertEqual(d.reason, 'path_traversal')
        d = self.call('query_db', {'query':'DROP TABLE findings'}, 'query', ref)
        self.assertEqual(d.decision, 'NEEDS_APPROVAL')
        self.assertEqual(self.calls, [])

    def test_secret_and_pii_detected_and_preserved_after_redaction(self):
        raw = 'Contact jane@example.com; key AKIAIOSFODNN7EXAMPLE'
        d = self.guard.handle(self.key, 'summarize', {'text':raw})
        self.assertEqual(d.decision, 'ALLOW')
        self.assertNotIn('AKIAIOSFODNN7EXAMPLE', d.output)
        self.assertNotIn('jane@example.com', d.output)
        self.assertTrue({Label.SECRET, Label.PII}.issubset(d.output_labels))
        for arg in ('host', 'endpoint', 'url'):
            args = {'host':'api.internal.example', arg:'status' if arg != 'host' else 'api.internal.example'}
            blocked = self.call('call_api', args, arg, d.output_id)
            self.assertEqual(blocked.reason, 'taint_sensitive_egress:' + arg)
        self.assertEqual(len(self.calls), 1)

    def test_invalid_and_other_agent_sources_fail_closed(self):
        ref = self.guard.track_source('key-research-123', 'source', [Label.TRUSTED_SYSTEM])
        for mapping in ({'path':[ref]}, {'path':['missing']}, {'path':[]},
                        {'path':'not-a-list'}, {'absent':['missing']}, ['wrong shape']):
            with self.subTest(mapping=mapping):
                d = self.guard.handle(self.key, 'read_file', {'path':'data/report.txt'}, arg_sources=mapping)
                self.assertEqual(d.reason, 'taint_invalid_source')
        self.assertEqual(self.calls, [])

    def test_evicted_source_fails_closed(self):
        self.guard.taint = TaintTracker(max_outputs=1)
        old = self.source(Label.UNTRUSTED_WEB)
        self.source(Label.TRUSTED_SYSTEM)
        d = self.call('read_file', {'path':'data/report.txt'}, 'path', old)
        self.assertEqual(d.reason, 'taint_invalid_source')

    def test_nested_sensitive_key_blocked(self):
        d = self.call('summarize', {'request':{'items':[{'command':'echo hello'}]}},
                      'request', self.source(Label.UNTRUSTED_WEB))
        self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:request')
        self.assertEqual(self.calls, [])

    def test_block_holds_even_if_scanner_returns_clean(self):
        ref = self.source(Label.UNTRUSTED_WEB)
        for scanner in ('regex', 'classifier'):
            self.guard.scanner = scanner
            with patch('doorkeeper.guard.scan_output', return_value=(False, 'ok', [])), \
                 patch('doorkeeper.guard.scan_output_classified', return_value=(False, 'ok', [])):
                d = self.call('query_db', {'query':'SELECT * FROM findings'}, 'query', ref)
                self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:query')
        self.assertEqual(self.calls, [])

    def test_tainted_query_cannot_enter_approval_queue(self):
        d = self.call('query_db', {'query':'DROP TABLE findings'}, 'query', self.source(Label.UNTRUSTED_WEB))
        self.assertEqual(d.reason, 'taint_untrusted_sensitive_arg:query')
        self.assertEqual(self.guard.list_approvals(), [])

    def test_approved_output_keeps_inherited_labels_after_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.guard.approvals_path = str(Path(tmp) / 'approvals.json')
            self.guard.policies[self.key].tool_rules['summarize'] = {'requires_approval':True}
            d = self.call('summarize', {'text':'ordinary'}, 'text', self.source(Label.UNTRUSTED_WEB))
            self.assertEqual(d.decision, 'NEEDS_APPROVAL')
            restarted = Guard(policies=self.guard.policies, audit_sink=Sink(),
                              executor=self.guard.executor, approvals_path=self.guard.approvals_path)
            approved = restarted.approve(d.approval_id)
            self.assertEqual(approved.decision, 'ALLOW')
            self.assertIn(Label.UNTRUSTED_WEB, approved.output_labels)
            blocked = restarted.handle(self.key, 'read_file', {'path':'data/report.txt'},
                                       arg_sources={'path':[approved.output_id]})
            self.assertEqual(blocked.reason, 'taint_untrusted_sensitive_arg:path')

    def test_source_config_and_invalid_label(self):
        guard = Guard(audit_sink=Sink(), tool_output_labels={'read_file':[Label.TRUSTED_SYSTEM]})
        d = guard.handle(self.key, 'read_file', {'path':'data/report.txt'})
        self.assertEqual(d.output_labels, (Label.TRUSTED_SYSTEM,))
        with self.assertRaises(ValueError):
            guard.track_source(self.key, 'hello', ['UNKNOWN_LABEL'])


if __name__ == '__main__':
    unittest.main()
