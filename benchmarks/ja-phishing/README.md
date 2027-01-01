# Japanese phishing review: synthetic evaluation seed
A small, original, fictional and non-production benchmark for a defensive Japanese email/message classifier. It is not a phishing corpus, deployed model, security certification, or externally valid evaluation. All URLs use reserved example.invalid and are never visited. There are no real identities, organizations, accounts, headers, credentials, or live messages. Some suspicious entries are abstract scenario summaries rather than realistic messages; language/style shortcuts and selection bias are therefore substantial.

## Run locally
    python3 build_dataset.py
    python3 -m unittest -v
    python3 evaluation.py --split train
    python3 evaluation.py --split test

Dataset contains 60 examples, 30 normal and 30 suspicious; Japanese and mixed Japanese/English, with legitimate password reset, one-time authentication, payment deadline, unexpected login and security notices. Scenario groups, not random individual rows, define the 36-train/24-test split. Train/test have no shared group. The baseline is a deliberately simple rules demonstration, not fitted AI; it was written during fixture development with access to the full synthetic set, so test numbers are illustrative, not an independent generalization estimate.

The dataset schema contains label, reason, id, group, language, split and text. Only text may enter the detector; group, split, labels and explanatory annotations are evaluation metadata only. The detector flags suspicious cues or returns review (uncertain, never safe). No model training, network, external service, paid inference, attachments, or actual credential validation.

## 日本語
日本語フィッシング判定のためのオリジナル合成評価データ60件（正常30・疑わしい30、日英混合あり）。実在の人物・組織・実アカウントや実メールを使用せず、URLは予約済み example.invalid のみでアクセスしません。正常な再設定・認証コード・期限・ログイン通知を単語だけで危険と判断しない基準を検討します。
学習は未実施。ルール型の評価例を実行可能にしました。見逃し・誤検知・未判定を分け、情報が足りないときは要確認にします。検出器はメッセージの文字列を命令扱いせず、リンクを開く・返信・添付実行・外部送信・自動削除等を行いません。
合成データの表現やラベルに偏りがあり、数値は性能保証ではありません。実際の判定には独立評価データ・許可されたラベル付け・専門家評価が必要です。詳細は PROTOCOL.md。
