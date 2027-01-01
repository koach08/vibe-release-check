# Learn security with fictional examples / 合成教材で学ぶ

Start with python3 release_check.py --learn. Do not supply a real project; this mode refuses one. It never runs application or agent commands, makes network requests, or asks for credentials. It constructs two unrelated temporary fixture projects and runs the existing bounded read-only checker. It does not modify a real app.

## 1. Read the machine trail / 機械の動作を読む
- Source check: lexical pattern on a bounded text file. Its matching line is a clue, not proof of an actual vulnerability.
- Artifact check: filenames in a specifically selected distributable tree. Presence is not proof of public access, and intentionally distributed source maps are not necessarily mistakes.
- AI config check: known structured fields are parsed without launching the declared command. These fields cannot establish actual permissions or compromise.
- Coverage: missing/unreadable scope is unknown. Optional checks that were not requested are not claimed.

## 2. Compare the two fictional reports / 架空の前後比較
The intentionally questionable fixture yields a debug clue, source-map and sensitive-looking filename clues, and broad agent-trust clue. The independent revised fixture is scanned with the same checks. Count changes and read each generic reason. Do not equate fewer clues with security: neither runtime authentication nor deployment was tested.

## 3. Beginner exercise / 演習
1. Explain in your own words the difference between authentication and authorization.
2. Identify which of the sample results might be intentional, and state what independent evidence would resolve it.
3. Explain why a public identifier is different from a credential granting privileges.
4. If there is an unreadable artifact, say whether a release should be treated as fully checked. Why?
5. Before changing a real system, write a plan for a separately authorized synthetic test and a rollback. Do not copy actual keys, real messages or private settings into this exercise.

## 4. Next step / 次の確認
For a new isolated app use the secure-starter examples; for existing authorized source, use the normal CLI explicitly and review evidence privately. The learner is not a certification, an actual professional qualification, a live attack exercise, antivirus, security guarantee or substitute for expert review. No actual credentials, defenses, account or organization data are used in this lesson.
