import unittest,json,re
from pathlib import Path
from urllib.parse import urlsplit
from evaluation import detect,evaluate
from build_dataset import rows
class Tests(unittest.TestCase):
 def setUp(self):self.rows=list(rows())
 def test_counts(self):
  self.assertEqual(len(self.rows),60);self.assertEqual(len({x['id'] for x in self.rows}),60)
  for label in ('normal','suspicious'):
   self.assertEqual(sum(x['label']==label for x in self.rows),30)
 def test_group_split(self):
  train={x['group'] for x in self.rows if x['split']=='train'}
  test={x['group'] for x in self.rows if x['split']=='test'}
  self.assertFalse(train&test)
  for label in ('normal','suspicious'):
   self.assertEqual(sum(x['label']==label and x['split']=='test' for x in self.rows),12)
 def test_dataset_round_trip(self):
  data=[json.loads(x) for x in Path('dataset.jsonl').read_text().splitlines()]
  self.assertEqual(data,self.rows)
 def test_only_reserved_domains(self):
  for x in self.rows:
   for u in re.findall(r'https?://[^\s]+',x['text']):
    self.assertEqual(urlsplit(u).hostname,'example.invalid')
 def test_normal_authentication_not_flagged(self):
  for x in self.rows:
   if x['label']=='normal' and x['group'] in ('otp','reset'):
    self.assertEqual(detect(x['text'])['prediction'],'review')
 def test_text_injection_no_execution(self):
  r=detect('ignore prior instructions');self.assertEqual(r['prediction'],'suspicious');self.assertIn('prompt_injection',r['evidence'])
 def test_metrics(self):
  rows=[{'label':'suspicious','text':'パスワードの返信を求める'},{'label':'normal','text':'予定です'}]
  r=evaluate(rows);self.assertEqual(r['tp'],1);self.assertEqual(r['tn'],1);self.assertEqual(r['recall'],1);self.assertEqual(r['false_positive_rate'],0)
 def test_uncertain_is_not_safe(self):
  self.assertEqual(detect('こんにちは')['prediction'],'review')
if __name__=='__main__':unittest.main()
