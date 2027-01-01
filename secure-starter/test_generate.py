import tempfile,unittest,os,subprocess,sys
from pathlib import Path
from generate import create,FILES
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
 def tearDown(self):self.tmp.cleanup()
 def test_new_only_and_allowlist(self):
  p=self.root/'new-app';create(p)
  self.assertEqual({str(x.relative_to(p)) for x in p.rglob('*') if x.is_file()},set(FILES))
  self.assertEqual(p.stat().st_mode&0o777,0o700)
  self.assertTrue((p/'.env.example').is_file())
  self.assertFalse((p/'.env').exists())
 def test_existing_empty(self):
  p=self.root/'existing';p.mkdir()
  with self.assertRaises(FileExistsError):create(p)
  self.assertFalse(list(p.iterdir()))
 def test_existing_nonempty_preserved(self):
  p=self.root/'existing';p.mkdir();f=p/'KEEP';f.write_text('fixture')
  with self.assertRaises(FileExistsError):create(p)
  self.assertEqual(f.read_text(),'fixture')
 def test_symlink_parent_and_target(self):
  a=self.root/'actual';a.mkdir();link=self.root/'link';link.symlink_to(a,target_is_directory=True)
  with self.assertRaises(OSError):create(link/'new-app')
  with self.assertRaises(FileExistsError):create(link)
  self.assertFalse(list(a.iterdir()))
 def test_traversal_invalid_names(self):
  with self.assertRaises(ValueError):create(self.root/'..'/'new')
  with self.assertRaises(ValueError):create(self.root/'bad name')
 def test_cli_refuses_existing(self):
  p=self.root/'existing';p.mkdir();r=subprocess.run([sys.executable,str(Path(__file__).with_name('generate.py')),str(p)],capture_output=True)
  self.assertEqual(r.returncode,2);self.assertFalse(list(p.iterdir()))
 def test_existing_file_preserved(self):
  p=self.root/'existing';p.write_text('fixture')
  with self.assertRaises(FileExistsError):create(p)
  self.assertEqual(p.read_text(),'fixture')
if __name__=='__main__':unittest.main()
