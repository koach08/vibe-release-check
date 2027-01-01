import unittest,tempfile,subprocess,sys,json,os
from pathlib import Path
from release_check import scan,markdown
class Tests(unittest.TestCase):
 def setUp(self):
    self.d=tempfile.TemporaryDirectory();self.root=Path(self.d.name)
 def tearDown(self):self.d.cleanup()
 def put(self,path,data):
    p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(data);return p
 def rules(self):return {f['rule'] for f in scan(self.root)['findings']}
 def test_secrets_redacted(self):
    value='synthetic-sensitive-value-123'
    self.put('.env','API_KEY='+value+'\nNEXT_PUBLIC_SERVICE_ROLE_KEY='+value)
    self.put('a.js','const password = "'+value+'";')
    r=scan(self.root);self.assertNotIn(value,json.dumps(r));self.assertNotIn(value,markdown(r))
    self.assertTrue({'dotenv-secret','credential-assignment','public-env-secret'}<=self.rules())
 def test_publishable_key(self):
    self.put('.env','NEXT_PUBLIC_API_KEY=synthetic-public-id')
    self.assertIn('public-env-key',self.rules());self.assertNotIn('public-env-secret',self.rules())
 def test_config(self):
    self.put('x.json','{"debug":true,"disableAuth":true,"public":true,"host":"0.0.0.0","allowedOrigins":["*"]}')
    self.assertTrue({'unsafe-debug','auth-disabled','storage-public','wildcard-bind','cors-wildcard'}<=self.rules())
 def test_rls(self):
    self.put('x.sql','ALTER TABLE t DISABLE ROW LEVEL SECURITY;\nCREATE POLICY a ON t USING (true);')
    self.assertTrue({'rls-disabled','rls-permissive'}<=self.rules())
 def test_skips(self):
    self.put('.git/config','DEBUG=true');self.put('node_modules/a.js','DEBUG=true')
    self.put('large.js','x'*1048577);os.symlink('/etc/passwd',self.root/'outside.sql')
    self.assertEqual(self.rules(),set());self.assertEqual(scan(self.root)['files_skipped'],2)
 def test_fifo(self):
    os.mkfifo(self.root/'pipe.js');self.assertEqual(scan(self.root)['files_skipped'],1)
 def test_lockfile_and_checklist(self):
    self.put('package-lock.json','{}');r=scan(self.root)
    self.assertEqual(r['lockfiles'],['package-lock.json']);self.assertEqual(len(r['checklist']),7)
 def test_clean(self):
    self.put('x.py','debug=False\nhost="127.0.0.1"')
    r=scan(self.root);self.assertEqual(r['findings'],[]);self.assertIn('not proof',r['limitations'])
 def test_unchanged(self):
    f=self.put('x.py','DEBUG=true');s=f.stat();scan(self.root)
    self.assertEqual(f.read_text(),'DEBUG=true');self.assertEqual(f.stat().st_mtime_ns,s.st_mtime_ns)
 def test_cli(self):
    self.put('x.sql','ALTER TABLE t DISABLE ROW LEVEL SECURITY;')
    p=subprocess.run([sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--format','json','--fail-on-high'],capture_output=True,text=True)
    self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['findings'][0]['rule'],'rls-disabled')
 def test_html_path_escape(self):
    self.put('<img>.js','debug=true');self.assertNotIn('<img>',markdown(scan(self.root)))
 def test_incomplete_cli(self):
    self.put('huge.js','a'*1048577)
    p=subprocess.run([sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--format','json','--fail-on-incomplete'],capture_output=True,text=True)
    self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stdout)['files_skipped'],1)
 def test_complete_cli(self):
    self.put('x.js','debug=false')
    p=subprocess.run([sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--fail-on-incomplete'],capture_output=True,text=True)
    self.assertEqual(p.returncode,0)
 def test_scan_limit(self):
    from unittest.mock import patch
    self.put('a.js','debug=true');self.put('b.js','debug=true')
    with patch('release_check.MAX_FILES',1):self.assertTrue(scan(self.root)['limit_reached'])
 def test_traversal_error(self):
    from unittest.mock import patch
    def walk(*args,**kwargs):
        kwargs['onerror'](PermissionError('synthetic inaccessible location'))
        return iter([])
    with patch('release_check.os.walk',walk):self.assertEqual(scan(self.root)['files_skipped'],1)
 def test_incomplete_takes_precedence(self):
    self.put('huge.js','a'*1048577);self.put('x.sql','ALTER TABLE t DISABLE ROW LEVEL SECURITY;')
    p=subprocess.run([sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--format','json','--fail-on-high','--fail-on-incomplete'],capture_output=True,text=True)
    self.assertEqual(p.returncode,2);self.assertTrue(json.loads(p.stdout)['findings'])
if __name__=='__main__':unittest.main()
