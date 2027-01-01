"""Fixed fictional desktop lesson. No existing project, credentials or network."""
from pathlib import Path
import tempfile
from review import scan

SCENARIOS={
 '正規の操作':None,'本人確認がない':0,'別の人のデータ':1,
 '登録確認が不十分':2,'操作が制限に達した':3,'費用の確認ができない':4,
 '同じ申請の再実行':5,'操作を一時保留':5,'保留を解除した後':None,
}
LAYERS=[
 ('本人確認','架空の認証済み本人情報を確認。'),
 ('権限・所有者','架空の本人の権限と所有者を確認。'),
 ('登録・利用目的','必要な登録確認を仮定。'),
 ('操作・全体の制限','接続元だけでなく本人、操作、組織・全体の枠を確認。'),
 ('費用予約','費用枠と予約の確定を確認。'),
 ('重複・一時保留','同じ申請を二重実行せず、本人確認付き保留を尊重。'),
 ('監査と結果','実ID・IP・秘密・本文を含めない集計を確認。'),
]
REASONS={
 '本人確認がない':'本人確認が未完了のため実行しない。',
 '別の人のデータ':'ログイン済みでも他人のデータへの権限がない。',
 '登録確認が不十分':'公式の本人確認経路が必要。',
 '操作が制限に達した':'操作枠が不十分。正規の再試行経路を案内する。',
 '費用の確認ができない':'確定費用が不明なため新たな有料実行を許可しない。',
 '同じ申請の再実行':'同一申請を二重に実行しない。',
 '操作を一時保留':'本人確認済みの期限付き保留を尊重する。',
}
def defense(scenario):
    if scenario not in SCENARIOS:raise ValueError('fictional scenario only')
    stop=SCENARIOS[scenario];steps=[]
    for i,(name,why) in enumerate(LAYERS):
        if i==len(LAYERS)-1:status='通過（架空）';reason='停止/通過の分類と件数を集計する想定。実記録なし。'
        elif stop is not None and i>stop:status='未評価';reason='前の段階で止まったため未評価。'
        elif i==stop:status='停止・要確認';reason=REASONS[scenario]
        else:status='通過（架空）';reason=why
        steps.append({'layer':name,'status':status,'reason':reason})
    return {'mode':'fictional_defense_lesson','steps':steps,'allowed':stop is None,
            'normal_use':'限られた操作を保留し、正規の他操作・利用者を一律に止めない。本人確認と解除経路を用意する。',
            'warning':'実防御設定や実アカウントを読まない想定例。実行・課金・遮断なし。安全保証や専門家の代替ではない。'}
def _put(root,name,value):
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value,encoding='utf-8')
def _fixture(root,revised):
    _put(root,'schema.sql','ALTER TABLE fixture ENABLE ROW LEVEL SECURITY;' if revised else 'ALTER TABLE fixture DISABLE ROW LEVEL SECURITY;')
    _put(root,'public-config.ts',"const NEXT_PUBLIC_IDENTIFIER='fictional-id';" if revised else "const NEXT_PUBLIC_SECRET_TOKEN='fictional-placeholder';")
    _put(root,'artifact/index.html','<p>fictional fixture</p>')
    if not revised:_put(root,'artifact/.env','NO_REAL_VALUE')
def scanner_lesson():
    with tempfile.TemporaryDirectory(prefix='vrc-learning-') as d:
        root=Path(d).resolve();before=root/'before';after=root/'after'
        _fixture(before,False);_fixture(after,True)
        rb=scan(str(before),include_paths=True);ra=scan(str(after),include_paths=True)
    def compact(r):
        return {'findings':r['findings'],'files_read':r['files_read'],'excluded_or_skipped':r['skipped'],'limit_reached':r['limits_reached'],'unverified':r['unverified']}
    return {'mode':'fictional_scanner_lesson','before':compact(rb),'after':compact(ra),
            'steps':['別々の架空フォルダを生成','上限付き静的点検・ファイル名確認','規則と架空の位置を表示','見直し後の架空例で再点検'],
            'warning':'実データ・実防御設定なし。検知ゼロは安全の証明ではない。認証・公開状態・実行時動作・ウイルス検知は未検査。'}
