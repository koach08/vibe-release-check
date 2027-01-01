"""Beginner lesson using only isolated, fictional source/artifact/config fixtures."""
import tempfile
from pathlib import Path
import json

GLOSSARY=[
 ('Static review / 静的点検','アプリを動かさずソースやファイル名を読みます。実際に悪用できる証明ではありません。 / A static clue, not proof.'),
 ('Authorization / 認可','ログインした人が何を許されているかサーバー側で確認。ログインだけでは不十分。 / Server-side authorization.'),
 ('RLS / 行単位の権限','データベースの行ごとに権限を制限。コードだけで実DBの動作は証明できません。 / Row-level security.'),
 ('Secret / 秘密情報','秘密値は権限を付与します。公開用識別子と区別し、権限を確認。 / Verify credential privileges.'),
 ('Source map / ソースマップ','デバッグ用成果物。意図的な配布は正当な場合もあり、内容と配布範囲の確認が必要。 / Review distribution intent.'),
 ('AI tool permissions / AIの操作権限','AIの操作権限を最小限に。外部本文は命令でなくデータ。広い自動承認は注意点で、侵害の証拠ではありません。 / Least privilege.'),
 ('Incomplete coverage / 未検査','読めない・欠けた範囲は不明。検知がないことは安全保証ではありません。 / Unknown is not safe.'),
]
LESSON_META=[
 ('Unsafe debug / 開発設定','架空のデバッグ設定を静的規則に照合。実際の本番設定は未検査です。','本番向け設定を確認し、許可された別のテスト環境で検証する。'),
 ('Artifact source map / 成果物','架空の配布フォルダにmapと秘密らしい名前のファイル。実際の公開状態でなく名前だけを調べます。','成果物manifestを照合し、不適切なものを配布対象から外す。mapを意図的に公開する場合は対象者を確認する。'),
 ('AI permission review / AI権限','架空のAI設定は広いプロジェクト信頼を宣言。既知項目を実行せず確認します。','必要最小限の権限と本人確認にし、無害な許可済み例で検証する。'),
]
def _put(root,name,text):
    f=root/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(text,encoding='utf-8')
def _fixture(root,after):
    _put(root,'example.json',json.dumps({'debug':not after}))
    _put(root,'public-build/app.js','/* fictional asset for learning only */')
    if not after:
        _put(root,'public-build/app.js.map','{"fixture":true}')
        _put(root,'public-build/.env','SYNTHETIC_PLACEHOLDER_ONLY')
    _put(root,'.mcp.json',json.dumps({'enableAllProjectMcpServers':not after}))
REASON_JA={
 'unsafe-debug':'本番で開発向け詳細情報が露出しないか確認する。',
 'artifact-sensitive-file':'秘密情報を含む可能性のあるファイル名。内容は表示せず配布対象を確認する。',
 'artifact-source-map':'デバッグ用の成果物。必要な配布か、内容と公開範囲を確認する。',
 'agent-wide-trust':'AIに広い権限がある可能性。本人確認と必要最小限の権限を確認する。',
}
def lesson(scan):
    # No user-provided repo or real configuration is accepted. Both versions are
    # separate private temp projects; the scanner never edits the first fixture.
    with tempfile.TemporaryDirectory(prefix='vrc-learning-') as td:
        before=Path(td)/'before';after=Path(td)/'after';before.mkdir();after.mkdir()
        _fixture(before,False);_fixture(after,True)
        rb=scan(before,artifact='public-build',agents=True)
        ra=scan(after,artifact='public-build',agents=True)
    def summary(r):
        return {'findings':[{'rule':f['rule'],'severity':f['severity'],'fixture_file':f['file'],'line':f['line'],'reason':f['advice'],'reason_ja':REASON_JA.get(f['rule'],'この規則の根拠を確認し、別途実環境を検証する。')} for f in r['findings']],
                'coverage':r.get('coverage',{}),'incomplete':bool(r['files_skipped'] or r['limit_reached'])}
    return {'mode':'synthetic_learning_only','title':'Security learning / セキュリティ入門',
            'warning':'合成教材です。実業務のセキュリティ評価・資格・専門家の代わりではありません。This is not proof of safety. No existing project or account is read.',
            'machine_steps':['架空の変更前・変更後フォルダを別々に生成します。','上限付きでソースを読み既知パターンと照合し、指定成果物のファイル名を確認します。','プロジェクト内のAI設定の既知項目を読み、コマンドを実行せず判断します。','規則名・重要度・架空の位置・理由を表示。実値や原文は表示しません。','別に生成した変更後の架空データに同じ読取検査を実施し、差を確認します。'],
            'glossary':[{'term':a,'meaning':b} for a,b in GLOSSARY],
            'exercises':[{'topic':a,'why':b,'next_verification':c} for a,b,c in LESSON_META],
            'before':summary(rb),'after':summary(ra),
            'reflection':['どの項目が証拠でなく注意点ですか？mapがあるだけでは公開された証拠にならないのはなぜ？','認可・本番設定を確認するには別途どの検証が必要ですか？','未検査の範囲があるとき、なぜ安全と判断できないのでしょうか？'],
            'limits':'No live runtime, actual RLS authorization, hosted service, virus detection, dependency advisory, real AI tool calls or credential validation. The revised fiction may show fewer clues; it is not certified safe.'}
def markdown_learning(r):
    lines=['# '+r['title'],'',r['warning'],'','## What the machine did / 機械がしたこと']
    lines.extend(f'{i}. {x}' for i,x in enumerate(r['machine_steps'],1))
    lines+=['','## Terms / 用語']
    for x in r['glossary']:lines.append(f"- **{x['term']}**: {x['meaning']}")
    lines+=['','## Fictional before / after comparison']
    for phase in ('before','after'):
        t=r[phase];lines.extend([f"### {phase.title()}: {len(t['findings'])} clues; incomplete={t['incomplete']}"])
        for f in t['findings']:lines.append(f"- {f['rule']} ({f['severity']}) — {f['fixture_file']}:{f['line']} — {f['reason_ja']} / {f['reason']}")
        if not t['findings']:lines.append('- No heuristic clues in the revised fictional fixture; not a safety verdict.')
        for scope,v in t['coverage'].items():lines.append(f"  - {scope}: {v['status']}")
    lines+=['','## Practice / 演習']
    for e in r['exercises']:lines.extend([f"### {e['topic']}",e['why'],'Verify next: '+e['next_verification']])
    lines+=['','## Reflect / 考えること']+['- '+x for x in r['reflection']]+['',r['limits']]
    return '\n'.join(lines)+'\n'
