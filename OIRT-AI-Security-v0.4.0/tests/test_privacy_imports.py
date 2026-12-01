import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from ai_audit import audit, classify, load_catalog, validate_policy
from dashboard import render
from importers import load_input, windows_xml, NS

KEY = b'x' * 32


class PrivacyTests(unittest.TestCase):
    def run_rows(self, rows, **kwargs):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'data.csv'
            with p.open('w', newline='', encoding='utf-8') as f:
                w = csv.writer(f)
                w.writerow(['timestamp','device','kind','destination','process','outcome'])
                w.writerows(rows)
            before = p.read_bytes()
            result = audit(p, KEY, {}, **kwargs)
            self.assertEqual(p.read_bytes(), before)
            return result

    def test_default_report_has_no_detail_hash_times_or_totals(self):
        r = audit('examples/ai_events.csv', KEY, {})
        self.assertEqual(r['summary'], [])
        self.assertEqual(set(r), {'tool_version','report_type','min_group_size','suppression_applied','summary','limitations'})
        for forbidden in ('ChatGPT','Claude','LAB-01','2026-01-01','device_token','matched','sha256'):
            self.assertNotIn(forbidden, json.dumps(r))

    def test_suppress_by_cell_not_service_and_not_record_count(self):
        rows = [['2026-01-01T00:00:00Z', f'd{i}', 'proxy', 'https://claude.ai/private?secret=VALUE', '', 'allowed'] for i in range(5)]
        rows += [['2026-01-01T00:00:01Z','d0','proxy','claude.ai','','blocked']] * 50
        r = self.run_rows(rows)
        self.assertEqual(len(r['summary']),1)
        self.assertEqual(r['summary'][0]['events'],5)
        self.assertEqual(r['summary'][0]['distinct_devices'],5)
        self.assertNotIn('blocked',json.dumps(r['summary']))
        self.assertNotIn('VALUE',json.dumps(r))
        self.assertTrue(r['suppression_applied'])

    def test_repeated_single_device_does_not_pass_threshold(self):
        r = self.run_rows([['','a','dns','claude.ai','','success']] * 100)
        self.assertEqual(r['summary'],[])

    def test_detail_requires_explicit_threshold_and_is_pseudonymous(self):
        with self.assertRaises(ValueError):
            audit('examples/demo.csv',KEY,{},include_findings=True)
        r = audit('examples/demo.csv',KEY,{},1,include_findings=True)
        self.assertIn('findings',r)
        self.assertNotIn('SYNTH-',json.dumps(r))
        other = audit('examples/demo.csv',b'y'*32,{},1,include_findings=True)
        self.assertNotEqual(r['findings'][0]['device_token'],other['findings'][0]['device_token'])
        for k in (0,-1):
            with self.assertRaises(ValueError): audit('examples/demo.csv',KEY,{},k)

    def test_csv_errors_and_limits(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'data'
            p.write_text('timestamp,device,kind,destination,process,outcome,device\n')
            with self.assertRaises(ValueError): load_input(p,'normalized')
            p.write_bytes(b'123456')
            with patch('importers.MAX_BYTES',5):
                with self.assertRaises(ValueError): load_input(p,'normalized')
            p.write_bytes(Path('examples/demo.csv').read_bytes())
            with patch('importers.MAX_RECORDS',2):
                with self.assertRaises(ValueError): load_input(p,'normalized')

    def test_custom_catalog_validation_and_suffixes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'catalog.json'
            p.write_text(json.dumps({'domains':{'example.org':'Custom','api.example.org':'Specific'},'processes':{'custom.exe':'Custom'}}))
            c=load_catalog(p)
            self.assertEqual(classify({'kind':'dns','destination':'x.api.example.org.'},c)[0],'Specific')
            self.assertIsNone(classify({'kind':'dns','destination':'example.org.evil.test'},c)[0])
            self.assertEqual(classify({'kind':'process','process':r'C:\X\custom.exe'},c)[0],'Custom')
            self.assertEqual(validate_policy({'Custom':'approved'},c),[])
            for name in ('*.example.org','https://example.org','EXAMPLE.org','-bad.org','bad..org'):
                p.write_text(json.dumps({'domains':{name:'Custom'},'processes':{'custom.exe':'Custom'}}))
                with self.assertRaises(ValueError): load_catalog(p)


class ImportTests(unittest.TestCase):
    def test_synthetic_formats(self):
        for name, fmt in [('windows.xml','windows-xml'),('defender-network.csv','defender-network'),('defender-process.csv','defender-process')]:
            with self.subTest(fmt=fmt):
                r=audit(Path('examples')/name,KEY,{},input_format=fmt)
                self.assertTrue(r['summary'])
                self.assertTrue(all(x['distinct_devices']==6 for x in r['summary']))
                self.assertNotIn('SYNTH',json.dumps(r))
                self.assertNotIn('C:\\',json.dumps(r))

    def xml(self, provider='Microsoft-Windows-Sysmon', eid='1', fields=None):
        fields = fields or '<Data Name="Image">C:\\Apps\\ollama.exe</Data>'
        return ('<Event xmlns="'+NS[1:-1]+'"><System><Provider Name="'+provider+'"/><EventID>'+eid+'</EventID><Computer>private-host</Computer></System><EventData>'+fields+'</EventData></Event>')

    def test_windows_allowlist_no_commandline_user_or_payload(self):
        fields='<Data Name="Image">C:\\Apps\\ollama.exe</Data><Data Name="CommandLine">SECRET_PROMPT</Data><Data Name="User">SECRET_USER</Data>'
        r=windows_xml(self.xml(fields=fields).encode())
        self.assertNotIn('SECRET',json.dumps(r))
        self.assertEqual(r[0]['process'],r'C:\Apps\ollama.exe')
        r=windows_xml(self.xml('Microsoft-Windows-Security-Auditing','4688','<Data Name="NewProcessName">cursor.exe</Data>').encode())
        self.assertEqual(r[0]['kind'],'process')

    def test_provider_binding_unsupported_and_duplicates(self):
        self.assertEqual(windows_xml(self.xml('FakeProvider').encode())[0]['kind'],'')
        self.assertEqual(windows_xml(self.xml(eid='999').encode())[0]['kind'],'')
        dup='<Data Name="Image">ollama.exe</Data><Data Name="Image">claude.exe</Data>'
        self.assertEqual(windows_xml(self.xml(fields=dup).encode())[0]['kind'],'')

    def test_xml_utf16_dtd_malformed_namespace(self):
        self.assertEqual(windows_xml(self.xml().encode('utf-16'))[0]['kind'],'process')
        for xml in ('<!DOCTYPE x [<!ENTITY x "secret">]><Events/>', '<Events><', '<Event/>'):
            for enc in ('utf-8','utf-16'):
                with self.assertRaises(ValueError): windows_xml(xml.encode(enc))

    def test_defender_unknown_action_never_becomes_success(self):
        from importers import defender_csv
        data=b'Timestamp,DeviceId,ActionType,RemoteUrl,ProcessCommandLine\n2026-01-01T00:00:00Z,A,Unexpected,claude.ai,SECRET\n'
        r=defender_csv(data,'defender-network')
        self.assertEqual(r[0]['kind'],'')
        self.assertNotIn('SECRET',json.dumps(r))
        with self.assertRaises(ValueError): defender_csv(b'Timestamp,DeviceName\na,b\n','defender-network')


class DashboardTests(unittest.TestCase):
    def test_local_html_and_escape(self):
        r=audit('examples/demo.csv',KEY,{})
        r['summary'][0]['service']='<script>alert(1)</script>'
        text=render(r)
        self.assertIn('&lt;script&gt;',text)
        self.assertNotIn('<script>',text)
        self.assertNotIn('device_token',text)
        self.assertIn("default-src 'none'",text)

    def test_reject_detail_low_k_and_forged_counts(self):
        with self.assertRaises(ValueError): render(audit('examples/demo.csv',KEY,{},1,include_findings=True))
        with self.assertRaises(ValueError): render(audit('examples/demo.csv',KEY,{},1))
        r=audit('examples/demo.csv',KEY,{})
        r['summary'][0]['distinct_devices']=1
        with self.assertRaises(ValueError): render(r)

    def test_cli_end_to_end_and_key_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            key=Path(d)/'audit.key';report=Path(d)/'report.json';page=Path(d)/'index.html'
            def run(args):return subprocess.run([sys.executable]+args,capture_output=True,text=True)
            self.assertEqual(run(['keygen.py',str(key)]).returncode,0)
            self.assertEqual(len(key.read_bytes()),32)
            self.assertNotEqual(run(['keygen.py',str(key)]).returncode,0)
            args=['ai_audit.py','examples/demo.csv','--key-file',str(key),'--policy','examples/policy.json','-o',str(report)]
            self.assertEqual(run(args).returncode,0)
            self.assertEqual(run(['dashboard.py',str(report),'-o',str(page)]).returncode,0)
            self.assertNotEqual(run(['dashboard.py',str(report),'-o',str(page)]).returncode,0)
            self.assertNotEqual(run(args).returncode,0)
            if os.name=='posix':
                key.chmod(0o644)
                report.unlink()
                self.assertNotEqual(run(args).returncode,0)
                self.assertFalse(report.exists())


class FailureBoundaryTests(unittest.TestCase):
    def test_all_inputs_unchanged(self):
        for name, fmt in [('demo.csv','normalized'),('windows.xml','windows-xml'),('defender-network.csv','defender-network'),('defender-process.csv','defender-process')]:
            p=Path('examples')/name
            before=p.read_bytes()
            audit(p,KEY,{},input_format=fmt)
            self.assertEqual(p.read_bytes(),before)

    def test_cli_malformed_input_does_not_echo_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.xml';key=Path(d)/'k';out=Path(d)/'out'
            p.write_text('<SECRET_CREDENTIAL')
            key.write_bytes(KEY);key.chmod(0o600)
            r=subprocess.run([sys.executable,'ai_audit.py',str(p),'--input-format','windows-xml','--key-file',str(key),'--policy','examples/policy.json','-o',str(out)],capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0)
            self.assertNotIn('SECRET_CREDENTIAL',r.stderr)
            self.assertFalse(out.exists())

    def test_defender_failure_and_utf8_bom(self):
        from importers import defender_csv
        data='\ufeffTimestamp,DeviceId,ActionType,RemoteUrl\n2026-01-01T10:00:00Z,ABC,ConnectionFailed,claude.ai\n'.encode('utf-8')
        r=defender_csv(data,'defender-network')
        self.assertEqual(r[0]['outcome'],'failure')
        self.assertEqual(r[0]['device'],'ABC')

    def test_empty_valid_input(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'empty.csv';p.write_text('timestamp,device,kind,destination,process,outcome\n')
            r=audit(p,KEY,{})
            self.assertEqual(r['summary'],[])
            self.assertFalse(r['suppression_applied'])
            self.assertIn('empty table',render(r))
