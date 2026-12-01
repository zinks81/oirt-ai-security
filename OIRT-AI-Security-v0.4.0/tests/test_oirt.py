import unittest
import tempfile
import hashlib
from pathlib import Path
from oirt import analyze

class TriageTests(unittest.TestCase):
    def test_sample(self):
        data = b'2026-01-01T10:00:00Z Failed password from 192.0.2.1\n'
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'log'; p.write_bytes(data); r = analyze(p)
            self.assertEqual(r['sha256'], hashlib.sha256(data).hexdigest())
            self.assertEqual(r['events'][0]['tags'], ['authentication_failure'])
            self.assertEqual(r['events'][0]['ipv4_observables'], ['192.0.2.1'])
            self.assertEqual(p.read_bytes(), data)
    def test_unknown_time_and_invalid_ip(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'log'; p.write_text('sudo 999.1.1.1')
            e = analyze(p)['events'][0]
            self.assertIsNone(e['timestamp_utc']); self.assertEqual(e['ipv4_observables'], [])


class RegressionTests(unittest.TestCase):
    def run_line(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'log'; p.write_text(text)
            return analyze(p)

    def test_port_number_is_not_event_id(self):
        self.assertEqual(self.run_line('listening on port 4625\n')['events'], [])

    def test_event_id_label_matches(self):
        e = self.run_line('Event ID: 4625 logon\n')['events'][0]
        self.assertEqual(e['tags'], ['authentication_failure'])

    def test_ip_at_end_of_sentence(self):
        e = self.run_line('Failed password from 192.0.2.1.\n')['events'][0]
        self.assertEqual(e['ipv4_observables'], ['192.0.2.1'])

    def test_version_like_string_is_not_ip(self):
        self.assertEqual(self.run_line('sudo 1.2.3.4.5\n')['events'][0]['ipv4_observables'], [])

    def test_syslog_stamp_kept_raw_not_guessed(self):
        e = self.run_line('Jan  1 10:00:00 sshd: Failed password from 192.0.2.1\n')['events'][0]
        self.assertIsNone(e['timestamp_utc'])
        self.assertEqual(e['timestamp_raw_unverified'], 'Jan  1 10:00:00')

    def test_summary_counts_ips_not_scopes(self):
        r = self.run_line('Failed password 192.0.2.1\nAccepted password 192.0.2.1\n')
        self.assertEqual(r['summary']['top_ipv4'], [{'ip': '192.0.2.1', 'events': 2}])
        self.assertEqual(r['events'][0]['ipv4_scopes'], {'192.0.2.1': 'private_or_reserved'})

    def test_empty_file(self):
        r = self.run_line('')
        self.assertEqual((r['lines'], r['events']), (0, []))
