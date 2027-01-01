"""Defensive, local SQLite reference for durable admission. Not a production gateway."""
import sqlite3,re,time,os,stat
from contextlib import closing
from types import MappingProxyType
from dataclasses import dataclass
from pathlib import Path
ID=re.compile(r'^[a-zA-Z0-9_-]{8,64}$')
OPERATIONS={'read','write','paid_model','register'}
EVENTS={'allowed','denied_auth','denied_scope','denied_challenge','denied_quota','denied_budget','denied_hold','duplicate','settled','hold_set','hold_cleared'}
@dataclass(frozen=True)
class Policy:
    # Illustrative cost units, not actual prices or production recommendations.
    action_limits:dict
    costs:dict
    global_action_limits:dict
    account_daily:int
    tenant_daily:int
    global_daily:int
    outstanding_global:int
    max_hold_seconds:int=900
    def validate(self):
        if set(self.action_limits)!=OPERATIONS or set(self.costs)!=OPERATIONS or set(self.global_action_limits)!=OPERATIONS:return False
        ints=[*self.action_limits.values(),*self.costs.values(),*self.global_action_limits.values(),self.account_daily,self.tenant_daily,self.global_daily,self.outstanding_global,self.max_hold_seconds]
        return all(type(x) is int and x>=0 for x in ints) and all(self.action_limits[x]>0 and self.global_action_limits[x]>0 for x in OPERATIONS) and 0<self.max_hold_seconds<=900 and self.costs['register']==0
DEFAULT=Policy(MappingProxyType({'read':20,'write':5,'paid_model':4,'register':2}),MappingProxyType({'read':0,'write':0,'paid_model':3,'register':0}),MappingProxyType({'read':50,'write':20,'paid_model':20,'register':4}),9,15,20,12)
@dataclass(frozen=True)
class Decision:
    allowed:bool
    code:str
    recovery:str=''
def denied(code):
    # Public caller need not see internal thresholds or detailed control state.
    return Decision(False,code,'Retry later or use the official support/review channel.')
class Ledger:
    """Only trusted server code should use this interface. SQLite is a local test/reference backend."""
    def __init__(self,path,policy=DEFAULT,*,create=False):
        if not policy.validate():raise ValueError('invalid policy')
        self.policy=Policy(MappingProxyType(dict(policy.action_limits)),MappingProxyType(dict(policy.costs)),MappingProxyType(dict(policy.global_action_limits)),policy.account_daily,policy.tenant_daily,policy.global_daily,policy.outstanding_global,policy.max_hold_seconds)
        p=Path(path)
        if str(p)==':memory:' or p.is_symlink():raise ValueError('ordinary persistent fixture file required')
        self.path=str(p.absolute())
        if create:
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600);os.close(fd)
        with closing(self.connect()) as db:
            if not create:
                if db.execute('PRAGMA application_id').fetchone()[0]!=0x56524331:raise ValueError('not this reference ledger')
                return
            db.executescript("""
            PRAGMA application_id=1448231729;
            CREATE TABLE IF NOT EXISTS reservations (
              request TEXT PRIMARY KEY, actor TEXT NOT NULL, tenant TEXT NOT NULL,
              operation TEXT NOT NULL, minute INTEGER NOT NULL, day INTEGER NOT NULL,
              cost INTEGER NOT NULL, state TEXT NOT NULL
                CHECK(state IN ('reserved','completed','unknown','confirmed_no_execution'))
            );
            CREATE INDEX IF NOT EXISTS v_actor_action ON reservations(actor,operation,minute);
            CREATE INDEX IF NOT EXISTS v_day ON reservations(day,tenant,actor);
            CREATE TABLE IF NOT EXISTS holds(actor TEXT, operation TEXT, expires INTEGER,
              PRIMARY KEY(actor,operation));
            CREATE TABLE IF NOT EXISTS events(minute INTEGER NOT NULL,event TEXT NOT NULL,operation TEXT NOT NULL,count INTEGER NOT NULL,PRIMARY KEY(minute,event,operation));
            """)
    def connect(self):
        p=Path(self.path);st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError('invalid ledger path')
        db=sqlite3.connect(p.as_uri()+'?mode=rw',uri=True,timeout=5,isolation_level=None)
        db.execute('PRAGMA foreign_keys=ON')
        return db
    @staticmethod
    def audit(db,now,event,operation):
        if event in EVENTS and operation in OPERATIONS:db.execute('INSERT INTO events VALUES(?,?,?,1) ON CONFLICT(minute,event,operation) DO UPDATE SET count=count+1',(now//60,event,operation))
    def admit(self,*,actor,tenant,operation,request_id,verified_session=False,verified_role=False,owner_scope=False,verified_signup_intent=False,now=None):
        # actor, tenant, flags, request ID and time MUST originate from trusted
        # server identity/context, not request JSON, user metadata, IP or an AI.
        try:
            t=int(time.time()) if now is None else now
            if type(t) is not int or t<0 or operation not in OPERATIONS or not all(isinstance(v,str) and ID.fullmatch(v) for v in (actor,tenant,request_id)):return denied('unavailable')
            if any(type(v) is not bool for v in (verified_session,verified_role,owner_scope,verified_signup_intent)):return denied('unavailable')
            p=self.policy;minute=t//60;day=t//86400
            with closing(self.connect()) as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    def reject(event,public_code):
                        self.audit(db,t,event,operation);db.commit();return denied(public_code)
                    if operation=='register':
                        if not verified_signup_intent:return reject('denied_challenge','review_required')
                    elif not verified_session or not verified_role:return reject('denied_auth','forbidden')
                    elif not owner_scope:return reject('denied_scope','forbidden')
                    if db.execute('SELECT 1 FROM holds WHERE actor=? AND operation=? AND expires>?',(actor,operation,t)).fetchone():return reject('denied_hold','review_required')
                    if db.execute('SELECT 1 FROM reservations WHERE request=?',(request_id,)).fetchone():return reject('duplicate','duplicate')
                    n=db.execute('SELECT count(*) FROM reservations WHERE actor=? AND operation=? AND minute=?',(actor,operation,minute)).fetchone()[0]
                    if n>=p.action_limits[operation]:return reject('denied_quota','try_later')
                    n=db.execute("SELECT count(*) FROM reservations WHERE operation=? AND minute=?",(operation,minute)).fetchone()[0]
                    if n>=p.global_action_limits[operation]:return reject('denied_quota','try_later')
                    cost=p.costs[operation]
                    if cost:
                        q="SELECT coalesce(sum(cost),0) FROM reservations WHERE day=? AND state!='confirmed_no_execution'"
                        own=db.execute(q+' AND actor=?',(day,actor)).fetchone()[0]
                        group=db.execute(q+' AND tenant=?',(day,tenant)).fetchone()[0]
                        overall=db.execute(q,(day,)).fetchone()[0]
                        outstanding=db.execute("SELECT coalesce(sum(cost),0) FROM reservations WHERE state IN ('reserved','unknown')").fetchone()[0]
                        if own+cost>p.account_daily or group+cost>p.tenant_daily or overall+cost>p.global_daily or outstanding+cost>p.outstanding_global:return reject('denied_budget','try_later')
                    db.execute('INSERT INTO reservations VALUES(?,?,?,?,?,?,?,?)',(request_id,actor,tenant,operation,minute,day,cost,'reserved'))
                    self.audit(db,t,'allowed',operation);db.commit()
                    return Decision(True,'reserved')
                except Exception:db.rollback();raise
        except (OSError,sqlite3.Error,ValueError,TypeError):return denied('unavailable')
    def settle(self,request_id,outcome,*,trusted_completion=False,now=None):
        # Unknown outcomes consume reserved cost. Only an authenticated internal
        # completion path can prove no execution; never refund from user input.
        if trusted_completion is not True or outcome not in ('completed','unknown','confirmed_no_execution') or not isinstance(request_id,str) or not ID.fullmatch(request_id):return False
        t=int(time.time()) if now is None else now
        try:
            if type(t) is not int or t<0:return False
            with closing(self.connect()) as db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT operation,state FROM reservations WHERE request=?',(request_id,)).fetchone()
                # Terminal states cannot be changed; unknown may be resolved only
                # by a later trusted completion reconciliation.
                if not row or row[1] not in ('reserved','unknown'):db.rollback();return False
                db.execute('UPDATE reservations SET state=? WHERE request=?',(outcome,request_id))
                self.audit(db,t,'settled',row[0]);db.commit();return True
        except (OSError,sqlite3.Error,ValueError):return False
    def hold(self,actor,operation,duration,*,verified_operator=False,now=None):
        # Manual action-scoped hold only; actual operator authorization external.
        t=int(time.time()) if now is None else now
        if verified_operator is not True or not isinstance(actor,str) or not ID.fullmatch(actor) or operation not in OPERATIONS or type(duration) is not int or not 0<duration<=self.policy.max_hold_seconds or type(t) is not int or t<0:return False
        try:
            with closing(self.connect()) as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO holds VALUES(?,?,?) ON CONFLICT(actor,operation) DO UPDATE SET expires=excluded.expires',(actor,operation,t+duration))
                self.audit(db,t,'hold_set',operation);db.commit();return True
        except (OSError,sqlite3.Error,ValueError):return False
    def clear_hold(self,actor,operation,*,verified_operator=False,now=None):
        t=int(time.time()) if now is None else now
        if verified_operator is not True or not isinstance(actor,str) or not ID.fullmatch(actor) or operation not in OPERATIONS or type(t) is not int or t<0:return False
        try:
            with closing(self.connect()) as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('DELETE FROM holds WHERE actor=? AND operation=?',(actor,operation))
                self.audit(db,t,'hold_cleared',operation);db.commit();return True
        except (OSError,sqlite3.Error,ValueError):return False
    def summary(self):
        # Counts only; no raw principal ID, IP, content, key, request ID or timestamps.
        try:
            with closing(self.connect()) as db:
                return {'available':True,'events':[{ 'event':e,'operation':o,'count':n} for e,o,n in db.execute('SELECT event,operation,sum(count) FROM events GROUP BY event,operation ORDER BY event,operation') if e in EVENTS and o in OPERATIONS]}
        except (OSError,sqlite3.Error,ValueError):return {'available':False,'events':[]}
