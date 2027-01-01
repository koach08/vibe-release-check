import unittest,json
from learning import defense,scanner_lesson,SCENARIOS
class Tests(unittest.TestCase):
    def test_fictional_before_after(self):
        r=scanner_lesson()
        self.assertTrue({'rls_disabled','public_secret_name','environment_file_present_not_read'}<={x['rule'] for x in r['before']['findings']})
        self.assertEqual(r['after']['findings'],[])
        self.assertNotIn('NO_REAL_VALUE',json.dumps(r));self.assertNotIn('vrc-learning-',json.dumps(r))
    def test_defense_scenarios(self):
        for scenario,stop in SCENARIOS.items():
            r=defense(scenario)
            self.assertEqual(len(r['steps']),7)
            self.assertEqual(r['allowed'],stop is None)
            if stop is not None:
                self.assertEqual(r['steps'][stop]['status'],'停止・要確認')
                self.assertTrue(all(s['status']=='未評価' for s in r['steps'][stop+1:-1]));self.assertEqual(r['steps'][-1]['status'],'通過（架空）')
        self.assertIn('解除',defense('操作を一時保留')['normal_use'])
    def test_reject_unrecognized_scenario(self):
        with self.assertRaises(ValueError):defense('real user input')
if __name__=='__main__':unittest.main()
