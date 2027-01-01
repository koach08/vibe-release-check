import unittest
from ransomware_review import Event, Watch, Proposal, decision, MAX_EVENTS, ReviewLedger

def ident(n):
    return f"{n:032x}"
SCOPE = ident(1)

class Tests(unittest.TestCase):
    def event(self, ts, fid, kind="modified", scope=SCOPE):
        return Event(ts, scope, ident(fid), kind)
    def test_small_normal_work(self):
        w = Watch(SCOPE)
        for i in range(10):
            w.ingest(self.event(i, i))
        self.assertEqual(w.assess().level, "no_threshold_signal")
        self.assertIn("unverified",w.assess().recommendation[0])
    def test_correlated_synthetic_burst(self):
        w = Watch(SCOPE)
        for i in range(50):
            w.ingest(self.event(i, i, "renamed" if i < 25 else "modified"))
        self.assertEqual(w.assess().level, "urgent_review")
        self.assertEqual(w.assess().distinct_files,50)
        w.ingest(self.event(500, 100))
        self.assertEqual(w.assess().level,"urgent_review")
    def test_normal_bulk_still_review_not_verdict(self):
        w=Watch(SCOPE)
        for i in range(50): w.ingest(self.event(i,i))
        self.assertEqual(w.assess().level,"review")
    def test_duplicate_same_file_not_distinct(self):
        w=Watch(SCOPE)
        for _ in range(100): w.ingest(self.event(1,3))
        self.assertEqual(w.assess().distinct_files,1)
        self.assertEqual(w.assess().level,"no_threshold_signal")
    def test_gaps_and_foreign_invalid(self):
        w=Watch(SCOPE)
        self.assertFalse(w.ingest(self.event(1,4,scope=ident(99))))
        self.assertEqual(w.assess().level,"review")
        self.assertTrue(w.assess().incomplete)
        self.assertFalse(w.ingest(Event(2,SCOPE,"filename/private", "modified")))
        self.assertFalse(w.ingest(self.event(float("nan"),4)))
    def test_bound_and_pause(self):
        w=Watch(SCOPE)
        for i in range(MAX_EVENTS+2): w.ingest(self.event(1,i))
        self.assertEqual(w.assess().count,MAX_EVENTS)
        self.assertTrue(w.assess().incomplete)
        w.pause()
        self.assertFalse(w.ingest(self.event(2,90)))
        self.assertTrue(w.paused)
    def test_scope_bound_confirmation_manual_only(self):
        p=Proposal(ident(10),ident(20),"isolation_review","synthetic")
        with self.assertRaises(ValueError): decision(p,approve=True,proposal_id=p.proposal_id,target_id=ident(30))
        a=decision(p,approve=True,proposal_id=p.proposal_id,target_id=p.target_id)
        self.assertEqual(a.status,"approved_for_manual_review")
        with self.assertRaises(ValueError): decision(a,approve=True,proposal_id=p.proposal_id,target_id=p.target_id)
    def test_ledger_replay_and_foreign_scope(self):
        l=ReviewLedger(SCOPE)
        p=Proposal(ident(10),ident(20),"isolation_review","synthetic")
        l.add(SCOPE,p)
        with self.assertRaises(ValueError): l.add(SCOPE,p)
        with self.assertRaises(ValueError): l.resolve(ident(9),p.proposal_id,p.target_id,approve=True)
        with self.assertRaises(ValueError): l.resolve(SCOPE,p.proposal_id,p.target_id,approve="yes")
        a=l.resolve(SCOPE,p.proposal_id,p.target_id,approve=True)
        self.assertEqual(a.status,"approved_for_manual_review")
        with self.assertRaises(ValueError): l.resolve(SCOPE,p.proposal_id,p.target_id,approve=True)
    def test_decline(self):
        p=Proposal(ident(10),ident(20),"recovery_review","synthetic")
        self.assertEqual(decision(p,approve=False,proposal_id=p.proposal_id,target_id=p.target_id).status,"declined")

if __name__=="__main__": unittest.main()
