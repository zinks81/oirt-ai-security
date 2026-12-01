import unittest, json, tempfile
from pathlib import Path
from ai_audit import audit, classify
class AuditTests(unittest.TestCase):
    def test_domain_boundary(self):
        self.assertIsNone(classify({'kind':'dns','destination':'chatgpt.com.evil.example'})[0])
        self.assertEqual(classify({'kind':'proxy','destination':'https://chatgpt.com/a'})[0],'ChatGPT')
    def test_sample(self):
        r=audit('examples/ai_events.csv',b'x'*32,{'DeepSeek':'prohibited'},1,include_findings=True)
        self.assertEqual(r['matched'],4); self.assertEqual(r['unmatched'],1)
        self.assertNotIn('LAB-01',json.dumps(r)); self.assertNotIn('/chat/example',json.dumps(r))
        self.assertEqual(r['findings'][0]['device_token'],r['findings'][1]['device_token'])
        self.assertEqual(r['findings'][3]['outcome'],'blocked')
    def test_key(self):
        with self.assertRaises(ValueError): audit('examples/ai_events.csv',b'x',{})
    def test_process(self):
        self.assertEqual(classify({'kind':'process','process':r'C:\Apps\ollama.exe'})[0],'Ollama')
    def test_bad_row(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.csv'; p.write_text('timestamp,device,kind,destination,process,outcome\n2026-01-01,,dns,chatgpt.com,,success\n')
            self.assertEqual(audit(p,b'x'*32,{},1,include_findings=True)['rejected'],1)


class ExtraTests(unittest.TestCase):
    def test_small_group_suppressed(self):
        r = audit('examples/ai_events.csv', b'x' * 32, {}, min_group_size=2)
        self.assertEqual(r['summary'], [])
        self.assertTrue(r['suppression_applied'])
        self.assertNotIn('matched', r)
        self.assertNotIn('findings', r)

    def test_group_threshold_met(self):
        r = audit('examples/ai_events.csv', b'x' * 32, {}, min_group_size=1)
        self.assertTrue(r['summary'])
        self.assertTrue(all('suppressed' not in row for row in r['summary']))

    def test_policy_validation(self):
        from ai_audit import validate_policy
        self.assertEqual(validate_policy({'ChatGPT': 'approved', 'Chatgpt': 'prohibited'}), ['Chatgpt'])
        with self.assertRaises(ValueError): validate_policy({'ChatGPT': 'allowed'})

    def test_time_range_and_zoneless(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'a.csv'
            p.write_text('timestamp,device,kind,destination,process,outcome\n'
                         '2026-01-01T10:00:00Z,A,dns,claude.ai,,success\n'
                         '2026-01-02T10:00:00+01:00,A,dns,claude.ai,,success\n'
                         '2026-01-03 10:00:00,A,dns,claude.ai,,success\n')
            r = audit(p, b'x' * 32, {}, 1, include_findings=True)
            self.assertEqual(r['first_seen_utc'], '2026-01-01T10:00:00+00:00')
            self.assertEqual(r['last_seen_utc'], '2026-01-02T09:00:00+00:00')
            self.assertEqual(r['invalid_or_zoneless_timestamps'], 1)

    def test_cli_refuses_overwrite_and_is_owner_only(self):
        import subprocess, sys, os
        with tempfile.TemporaryDirectory() as d:
            key = Path(d) / 'k'; key.write_bytes(b'x' * 32); key.chmod(0o600)
            out = Path(d) / 'out.json'
            cmd = [sys.executable, 'ai_audit.py', 'examples/ai_events.csv', '--key-file', str(key),
                   '--policy', 'examples/policy.json', '-o', str(out), '--aggregate-only', '--min-group-size', '1']
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            self.assertNotIn('findings', json.loads(out.read_text()))
            if os.name == 'posix': self.assertEqual(out.stat().st_mode & 0o077, 0)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
