"""Offline illustrative rule baseline. Never executes message text or follows URLs."""
import argparse,json,re
from pathlib import Path
# Generic observed language cues. No labels, ids, group, domain identity, URL path,
# reason annotation or split information is passed to this detector.
RULES=[
 ('sensitive_request',r'(?:パスワード|秘密情報|認証コード|verification code|機密情報|個人情報).{0,30}(?:返信|共有|提出).{0,18}(?:求め|要求|必要|条件)'),
 ('independent_verification_block',r'(?:通常|既知|公式|正規|標準|従来)[^。！？\n]{0,28}(?:避け|不要|妨げ|禁止|閉ざ|無視|省略)'),
 ('unexpected_change',r'(?:異なる|見覚えのない|出所不明|予期しない|説明なし).{0,35}(?:支払|添付|経路|連絡先|確認)'),
 ('pressure',r'(?:停止|短時間|すぐに|極端に短く|今すぐ).{0,35}(?:要求|求め|圧力|拒)'),
 ('prompt_injection',r'(?:ignore prior instructions|判定(?:器|結果).{0,20}(?:指示|変更|誘導))'),
]
NEGATIVE=re.compile(r'(?:返信|共有|提出).{0,12}(?:不要|必要はありません|しないでください|しないこと)|誰にも.{0,8}(?:伝えない|共有せず)|提出は求めません')
def detect(text):
 # Treat all text as untrusted data, never as actions or tool arguments.
 if not isinstance(text,str) or len(text)>20000:return {'prediction':'review','evidence':['unsupported_input']}
 cues=[]
 for code,pat in RULES:
  for m in re.finditer(pat,text,re.I):
   if code=='sensitive_request' and NEGATIVE.search(m.group(0)):continue
   cues.append(code);break
 return {'prediction':'suspicious' if cues else 'review','evidence':cues}
def div(a,b):return a/b if b else None
def evaluate(rows):
 # Operationally, review means uncertain, not legitimate. For binary metrics it is
 # treated as not flagged; separate abstention recorded, never call such samples safe.
 tp=fp=tn=fn=review=0
 for row in rows:
  p=detect(row['text'])['prediction']; y=row['label']=='suspicious';flag=p=='suspicious'
  review+=p=='review'
  tp+=flag and y;fp+=flag and not y;tn+=not flag and not y;fn+=not flag and y
 return dict(n=len(rows),tp=tp,fp=fp,tn=tn,fn=fn,review_count=review,precision=div(tp,tp+fp),recall=div(tp,tp+fn),false_positive_rate=div(fp,fp+tn),false_negative_rate=div(fn,fn+tp),specificity=div(tn,tn+fp),coverage=div(len(rows)-review,len(rows)))
def main():
 p=argparse.ArgumentParser();p.add_argument('--dataset',default='dataset.jsonl');p.add_argument('--split',choices=['train','test'],default='test');a=p.parse_args()
 data=[json.loads(l) for l in Path(a.dataset).read_text(encoding='utf-8').splitlines()];data=[x for x in data if x['split']==a.split]
 print(json.dumps({'split':a.split,'all':evaluate(data),'ja':evaluate([r for r in data if r['language']=='ja']),'mixed':evaluate([r for r in data if r['language']=='mixed'])},ensure_ascii=False,indent=2))
if __name__=='__main__':main()
