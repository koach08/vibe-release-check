import unittest,tempfile,os,json,hashlib,subprocess,sys
from pathlib import Path
from release_check import scan
from release_extensions import sarif,hide_paths
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name).resolve()
    def tearDown(self):self.tmp.cleanup()
    def put(self,name,data):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(data);return p
    def manifest(self,entries):
        return self.put('expected.json',json.dumps({'schema':1,'files':[{'path':n,'sha256':hashlib.sha256(v.encode()).hexdigest()} for n,v in entries]}))
    def rules(self,r):return {f['rule'] for f in r['findings']}
    def test_artifact_explicit_only(self):
        self.put('dist/public/app.js.map','synthetic map')
        self.put('dist/public/.env','SYNTHETIC_SENTINEL_PRIVATE')
        self.put('dist/public/.git/config','synthetic git config')
        self.assertNotIn('artifact-source-map',self.rules(scan(self.root)))
        r=scan(self.root,artifact='dist/public')
        self.assertTrue({'artifact-source-map','artifact-sensitive-file','artifact-git-metadata'}<=self.rules(r))
        self.assertNotIn('SYNTHETIC_SENTINEL_PRIVATE',json.dumps(r))
        self.assertEqual(r['coverage']['artifact']['status'],'complete')
    def test_exact_manifest(self):
        self.put('dist/app.js','approved')
        self.manifest([('app.js','approved')])
        r=scan(self.root,artifact='dist',manifest='expected.json')
        self.assertEqual(r['coverage']['artifact']['drift'],'compared')
        self.assertFalse(any(x.startswith('artifact-drift') for x in self.rules(r)))
    def test_manifest_drift_changed_missing_extra(self):
        self.put('dist/app.js','changed')
        self.put('dist/extra.txt','extra')
        self.manifest([('app.js','approved'),('missing.txt','old')])
        r=scan(self.root,artifact='dist',manifest='expected.json')
        self.assertTrue({'artifact-drift-changed','artifact-drift-missing','artifact-drift-extra'}<=self.rules(r))
    def test_manifest_invalid_and_path_boundary(self):
        self.put('dist/app.js','x')
        self.put('expected.json','{"schema":1,"files":[{"path":"../other","sha256":"'+('a'*64)+'"}]}')
        r=scan(self.root,artifact='dist',manifest='expected.json')
        self.assertEqual(r['coverage']['artifact']['drift'],'invalid_manifest')
        self.assertGreater(r['files_skipped'],0)
        self.assertEqual(scan(self.root,artifact='../outside')['coverage']['artifact']['status'],'incomplete')
    def test_artifact_symlink_and_hardlink_incomplete(self):
        p=self.put('dist/real.js','fixture')
        (self.root/'dist/link.js').symlink_to(p)
        os.link(p,self.root/'dist/hard.js')
        self.manifest([('real.js','fixture'),('absent.txt','old')])
        r=scan(self.root,artifact='dist',manifest='expected.json')
        self.assertEqual(r['coverage']['artifact']['drift'],'incomplete')
        self.assertNotIn('artifact-drift-missing',self.rules(r))
    def test_agent_config_static_no_value_output(self):
        self.put('.mcp.json',json.dumps({'mcpServers':{'fictional':{'command':'npx','args':['fixture','SENTINEL_NEVER_PRINT'],'env':{'API_KEY':'SYNTHETIC_PRIVATE_VALUE'},'autoApprove':['read']}},'enableAllProjectMcpServers':True}))
        self.put('.codex/config.toml','approval_policy = "never"\nsandbox_mode = "danger-full-access"')
        r=scan(self.root,agents=True);rules=self.rules(r)
        self.assertTrue({'agent-wide-trust','agent-auto-approve','agent-package-launch'}<=rules)
        self.assertNotIn('SENTINEL_NEVER_PRINT',json.dumps(r));self.assertNotIn('SYNTHETIC_PRIVATE_VALUE',json.dumps(r))
    def test_agent_no_config_and_duplicate_invalid(self):
        r=scan(self.root,agents=True)
        self.assertEqual(r['coverage']['agent_config']['status'],'not_found');self.assertGreater(r['files_skipped'],0)
        self.put('.mcp.json','{"a":1,"a":2}')
        r=scan(self.root,agents=True)
        self.assertEqual(r['coverage']['agent_config']['status'],'incomplete')
    def test_sarif_default_no_path_or_value(self):
        self.put('private-human-name.js','DEBUG=true')
        self.put('dist/private-human-map.js.map','data')
        r=scan(self.root,artifact='dist')
        s=sarif(r);raw=json.dumps(s)
        self.assertEqual(s['version'],'2.1.0');self.assertNotIn('private-human',raw)
        self.assertNotIn('locations',raw)
        self.assertIn('locations',json.dumps(sarif(r,True)))
        hide_paths(r);self.assertNotIn('private-human',json.dumps(r))
    def test_cli_incomplete_requested_scope(self):
        p=subprocess.run([sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--format','sarif','--artifact','absent','--fail-on-incomplete'],capture_output=True,text=True)
        self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stdout)['runs'][0]['properties']['coverage']['artifact']['status'],'incomplete')
    def test_cli_path_opt_in(self):
        self.put('fixture.js','debug=true')
        cli=[sys.executable,str(Path(__file__).with_name('release_check.py')),str(self.root),'--format','sarif']
        p=subprocess.run(cli,capture_output=True,text=True);self.assertNotIn('fixture.js',p.stdout)
        p=subprocess.run(cli+['--sarif-local-paths'],capture_output=True,text=True);self.assertIn('fixture.js',p.stdout)
    def test_empty_artifact_and_symlink_dir_are_incomplete(self):
        (self.root/'dist').mkdir()
        self.assertEqual(scan(self.root,artifact='dist')['coverage']['artifact']['status'],'incomplete')
        p=self.root/'actual';p.mkdir();(self.root/'linked').symlink_to(p,target_is_directory=True)
        self.assertGreater(scan(self.root)['files_skipped'],0)
    def test_source_total_cap(self):
        from unittest.mock import patch
        self.put('fixture.js','debug=true')
        with patch('release_check.MAX_TOTAL_BYTES',1):self.assertTrue(scan(self.root)['limit_reached'])
if __name__=='__main__':unittest.main()
