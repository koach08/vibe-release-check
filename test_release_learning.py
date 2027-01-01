import unittest,tempfile,subprocess,sys,json
from pathlib import Path
from release_check import scan
from release_learning import lesson,markdown_learning
class Tests(unittest.TestCase):
    def test_actual_fictional_before_after(self):
        data=lesson(scan)
        self.assertEqual(data['mode'],'synthetic_learning_only')
        self.assertTrue({'unsafe-debug','artifact-source-map','artifact-sensitive-file','agent-wide-trust'}<={f['rule'] for f in data['before']['findings']})
        self.assertEqual(data['after']['findings'],[])
        self.assertFalse(data['before']['incomplete'])
        self.assertFalse(data['after']['incomplete'])
        text=json.dumps(data);self.assertNotIn('SYNTHETIC_PLACEHOLDER_ONLY',text);self.assertNotIn('vrc-learning-',text)
        self.assertIn('not proof of safety',data['warning'])
    def test_cli_no_real_repo(self):
        cli=[sys.executable,str(Path(__file__).with_name('release_check.py')),'--learn','--format','json']
        p=subprocess.run(cli,capture_output=True,text=True)
        self.assertEqual(p.returncode,0);self.assertEqual(json.loads(p.stdout)['mode'],'synthetic_learning_only')
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'fixture.js';f.write_text('SENSITIVE_USER_FIXTURE')
            q=subprocess.run(cli+[d],capture_output=True,text=True)
            self.assertEqual(q.returncode,2);self.assertNotIn('SENSITIVE_USER_FIXTURE',q.stdout+q.stderr);self.assertEqual(f.read_text(),'SENSITIVE_USER_FIXTURE')
    def test_no_action_flags_and_explanation(self):
        cli=[sys.executable,str(Path(__file__).with_name('release_check.py')),'--learn','--agent-config']
        self.assertEqual(subprocess.run(cli,capture_output=True).returncode,2)
        s=markdown_learning(lesson(scan));self.assertIn('機械がしたこと',s);self.assertIn('演習',s);self.assertIn('not a safety verdict',s)
if __name__=='__main__':unittest.main()
