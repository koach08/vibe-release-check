"""Fictional walkthrough; no actual accounts, IPs, paid calls or user-supplied DB."""
import json,tempfile
from pathlib import Path
from admission import Ledger
def run():
    with tempfile.TemporaryDirectory(prefix='vrc-admission-fixture-') as d:
        l=Ledger(Path(d)/'fictional.sqlite',create=True)
        base={'actor':'fictional_actor_a','tenant':'fictional_tenant_a','operation':'paid_model','verified_session':True,'verified_role':True,'owner_scope':True,'now':1800000000}
        examples=[]
        def execute(label,request,**kw):
            x={**base,'request_id':request,**kw};r=l.admit(**x)
            examples.append({'scenario':label,'allowed':r.allowed,'decision':r.code})
        execute('認証不明の操作','fictional_req_1',verified_session=False)
        execute('本人以外の対象','fictional_req_2',owner_scope=False)
        execute('正規の操作予約（実行なし）','fictional_req_3')
        execute('同じ申請の再実行を防止','fictional_req_3')
        execute('他の正規利用者への影響を限定','fictional_req_4',actor='fictional_actor_b')
        l.hold(base['actor'],'paid_model',60,verified_operator=True,now=base['now'])
        execute('本人確認後の一時保留','fictional_req_5')
        execute('保留範囲外の正規操作','fictional_req_6',operation='read')
        l.clear_hold(base['actor'],'paid_model',verified_operator=True,now=base['now'])
        execute('保留解除後の正規操作','fictional_req_7')
        return {'mode':'fictional_local_admission_demo','examples':examples,'audit':l.summary(),'warning':'合成例。実アカウント・通信・費用・本番設定には接続せず、実際のセキュリティや料金上限の保証ではありません。'}
if __name__=='__main__':print(json.dumps(run(),ensure_ascii=False,indent=2))
