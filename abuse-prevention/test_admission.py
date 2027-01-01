import unittest,tempfile,sqlite3,json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from admission import Ledger,Policy,DEFAULT
A='fixture_actor_a';B='fixture_actor_b';C='fixture_actor_c';T='fixture_tenant_a';U='fixture_tenant_b'
class Tests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'fixture.sqlite';self.l=Ledger(self.path,create=True);self.now=1800000000;self.n=0
 def tearDown(self): self.tmp.cleanup()
 def allow(self,actor=A,tenant=T,operation='write',**kw):
    self.n+=1
    args=dict(actor=actor,tenant=tenant,operation=operation,request_id='fixture_req_'+str(self.n),verified_session=True,verified_role=True,owner_scope=True,now=self.now)
    args.update(kw);return self.l.admit(**args)
 def test_auth_and_owner_denied(self):
    self.assertFalse(self.allow(verified_session=False).allowed);self.assertFalse(self.allow(verified_role=False).allowed);self.assertFalse(self.allow(owner_scope=False).allowed)
    self.assertTrue(self.allow().allowed)
 def test_no_ip_identity_and_global_operation_limits(self):
    # No source-IP dimension exists. Same verified actor remains constrained.
    for _ in range(5):self.assertTrue(self.allow().allowed)
    self.assertFalse(self.allow().allowed);self.assertTrue(self.allow(actor=B).allowed)
 def test_duplicate_no_repeat(self):
    self.assertTrue(self.allow(request_id='fixture_duplicate').allowed)
    self.assertEqual(self.allow(request_id='fixture_duplicate').code,'duplicate')
 def test_signup_challenge_and_global_limit(self):
    self.assertFalse(self.allow(operation='register',verified_session=False,verified_signup_intent=False).allowed)
    for actor in (A,B,C,'fixture_actor_d'):self.assertTrue(self.allow(actor=actor,operation='register',verified_session=False,verified_signup_intent=True).allowed)
    self.assertFalse(self.allow(actor='fixture_actor_e',operation='register',verified_session=False,verified_signup_intent=True).allowed)
 def test_account_cost_limit(self):
    for _ in range(3):self.assertTrue(self.allow(operation='paid_model').allowed)
    self.assertFalse(self.allow(operation='paid_model').allowed);self.assertTrue(self.allow(actor=B,operation='paid_model').allowed)
 def test_tenant_global_pending_and_daily(self):
    # Explicitly finalize costs to distinguish spend budget from unresolved cap.
    for i in range(3):
      rid='fixture_a_'+str(i);self.assertTrue(self.allow(operation='paid_model',request_id=rid).allowed);self.assertTrue(self.l.settle(rid,'completed',trusted_completion=True,now=self.now))
    for i in range(2):
      rid='fixture_b_'+str(i);self.assertTrue(self.allow(actor=B,operation='paid_model',request_id=rid).allowed);self.assertTrue(self.l.settle(rid,'completed',trusted_completion=True,now=self.now))
    self.assertFalse(self.allow(actor=B,operation='paid_model').allowed)
    self.assertTrue(self.allow(actor=C,tenant=U,operation='paid_model').allowed)
    self.assertFalse(self.allow(actor=C,tenant=U,operation='paid_model').allowed)
 def test_unknown_outcome_not_refunded_and_reconciliation(self):
    rid='fixture_unknown';self.assertTrue(self.allow(operation='paid_model',request_id=rid).allowed)
    self.assertFalse(self.l.settle(rid,'confirmed_no_execution'))
    self.assertTrue(self.l.settle(rid,'unknown',trusted_completion=True,now=self.now))
    self.assertTrue(self.l.settle(rid,'confirmed_no_execution',trusted_completion=True,now=self.now))
    self.assertFalse(self.l.settle(rid,'completed',trusted_completion=True,now=self.now))
 def test_pending_across_midnight(self):
    for i,actor in enumerate((A,B,C,'fixture_actor_d')):
      self.assertTrue(self.allow(actor=actor,tenant=U if i>=2 else T,operation='paid_model').allowed)
    self.now+=86400
    self.assertFalse(self.allow(actor=A,operation='paid_model').allowed)
    self.assertTrue(self.allow(actor=A,operation='read').allowed)
 def test_manual_hold_reversible_and_scope(self):
    self.assertFalse(self.l.hold(A,'paid_model',60,now=self.now))
    self.assertTrue(self.l.hold(A,'paid_model',60,verified_operator=True,now=self.now))
    self.assertFalse(self.allow(operation='paid_model').allowed);self.assertTrue(self.allow(operation='read').allowed);self.assertTrue(self.allow(actor=B,operation='paid_model').allowed)
    self.assertFalse(self.l.clear_hold(A,'paid_model',now=self.now));self.assertTrue(self.l.clear_hold(A,'paid_model',verified_operator=True,now=self.now))
    self.assertTrue(self.allow(operation='paid_model').allowed)
 def test_hold_expiry(self):
    self.assertTrue(self.l.hold(A,'write',60,verified_operator=True,now=self.now))
    self.now+=61;self.assertTrue(self.allow().allowed)
 def test_persistence_and_backend_failure(self):
    for _ in range(5):self.assertTrue(self.allow().allowed)
    self.l=Ledger(self.path);self.assertFalse(self.allow().allowed)
    self.path.unlink();self.assertEqual(self.allow().code,'unavailable');self.assertFalse(self.path.exists())
 def test_existing_db_not_modified(self):
    p=Path(self.tmp.name)/'other.sqlite';p.write_bytes(b'fixture')
    with self.assertRaises(FileExistsError):Ledger(p,create=True)
    self.assertEqual(p.read_bytes(),b'fixture')
 def test_atomic_concurrent_reservation(self):
    def run(i):return self.l.admit(actor=A,tenant=T,operation='paid_model',request_id='fixture_thread_'+str(i),verified_session=True,verified_role=True,owner_scope=True,now=self.now).allowed
    with ThreadPoolExecutor(max_workers=6) as pool: result=list(pool.map(run,range(6)))
    self.assertEqual(sum(result),3)
 def test_audit_summary_counts_only(self):
    self.allow();self.allow(verified_session=False)
    r=self.l.summary();self.assertTrue(r['available']);s=json.dumps(r);self.assertNotIn(A,s);self.assertNotIn(T,s);self.assertNotIn('fixture_req_',s);self.assertIn('denied_auth',s)
 def test_unknown_stays_reserved_until_confirmed(self):
    rid='fixture_unknown_a'
    self.assertTrue(self.allow(operation='paid_model',request_id=rid).allowed)
    self.assertTrue(self.l.settle(rid,'unknown',trusted_completion=True,now=self.now))
    for _ in range(2):self.assertTrue(self.allow(operation='paid_model').allowed)
    self.assertFalse(self.allow(operation='paid_model').allowed)
    self.assertTrue(self.l.settle(rid,'confirmed_no_execution',trusted_completion=True,now=self.now))
    self.assertTrue(self.allow(operation='paid_model').allowed)
 def test_global_write_limit_multiple_accounts(self):
    for i in range(4):
      for _ in range(5):self.assertTrue(self.allow(actor='fixture_actor_'+str(i)).allowed)
    self.assertFalse(self.allow(actor='fixture_actor_5').allowed)
 def test_invalid_policy_does_not_create_database(self):
    p=Path(self.tmp.name)/'invalid.sqlite'
    bad=Policy({},DEFAULT.costs,DEFAULT.global_action_limits,9,15,20,12)
    with self.assertRaises(ValueError):Ledger(p,bad,create=True)
    self.assertFalse(p.exists())
if __name__=='__main__':unittest.main()
