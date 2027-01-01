import SwiftUI
import ReviewCore

struct LearningPanel: View {
    @State private var sample:FictionalLearningScan?
    @State private var scanBusy=false
    @State private var scanFailed=false
    @State private var scenario:DefenseScenario = .legitimate

    var body: some View {
        VStack(alignment:.leading, spacing:18) {
            Text("架空の例で、機械の判断を知る").font(.title2.bold())
            Text("実アプリ、アカウント、秘密値、端末の防御設定は対象にしません。攻撃の再現ではなく、防御の考え方を学ぶ教材です。").foregroundStyle(.secondary)
            GroupBox("01  静的点検の前後を比べる") {
                VStack(alignment:.leading,spacing:10) {
                    Text("架空の前後2フォルダに、既存の読み取り点検を実行します。")
                    Button("架空例を点検する",systemImage:"scope") {
                        scanBusy=true;scanFailed=false;sample=nil
                        Task {
                            let result=await Task.detached(priority:.userInitiated){ScanLearning.run()}.value
                            sample=result;scanFailed=result == nil;scanBusy=false
                        }
                    }.buttonStyle(.borderedProminent).disabled(scanBusy)
                    if scanBusy {ProgressView("合成例を点検しています…")}
                    if scanFailed {Text("教材の点検を完了できませんでした。未検査です。").foregroundStyle(.orange)}
                    if let sample {
                        ViewThatFits(in:.horizontal) {
                            HStack(alignment:.top,spacing:12){phase("点検前",sample.before);phase("見直し後",sample.after)}
                            VStack(alignment:.leading,spacing:12){phase("点検前",sample.before);phase("見直し後",sample.after)}
                        }
                        Text(sample.explanation).font(.callout).foregroundStyle(.secondary)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GroupBox("02  防御レイヤーをたどる（架空モデル）") {
                VStack(alignment:.leading,spacing:12) {
                    Text("実際の防御設定や本番レート制限は読みません。この表示は学習用の判定モデルで、設定変更や利用者の遮断を実行しません。").foregroundStyle(.secondary)
                    Picker("架空の状況",selection:$scenario) {
                        ForEach(DefenseScenario.allCases){Text($0.rawValue).tag($0)}
                    }.pickerStyle(.menu)
                    let result=DefenseLearning.evaluate(scenario)
                    VStack(alignment:.leading,spacing:9) {
                        ForEach(result.steps) { step in
                            VStack(alignment:.leading,spacing:4) {
                                HStack(alignment:.firstTextBaseline) {
                                    Text(step.name).font(.headline)
                                    Spacer()
                                    Text(step.status.rawValue).font(.caption.weight(.semibold))
                                        .foregroundStyle(step.status == .pass ? Color.teal : step.status == .notEvaluated ? Color.secondary : Color.orange)
                                }
                                Text(step.explanation).font(.callout).foregroundStyle(.secondary)
                            }.padding(.vertical,4)
                            if step.id != result.steps.last?.id {Divider()}
                        }
                    }
                    Label(result.allowed ? "架空モデル：通過" : "架空モデル：停止・要確認",systemImage:result.allowed ? "checkmark.circle" : "exclamationmark.triangle")
                        .font(.headline).foregroundStyle(result.allowed ? Color.teal : Color.orange)
                    Text(result.explanation)
                    Text(result.normalUse).font(.callout).foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GroupBox("03  登録ボット・認証の証拠チェック") {
                SignupLearningPanel()
            }
            GroupBox("04  自分で考える") {
                VStack(alignment:.leading,spacing:8) {
                    Text("• ログインしていることと、他人のデータを見る権限があることは同じですか？")
                    Text("• 検出が0件でも、実際の認証や公開状態が未検査なら安全と断定できますか？")
                    Text("• 費用や実行結果が不明な時、なぜ新しい高額操作を止めるのでしょうか？")
                    Text("• 正常利用者が誤って止まった時、どのような確認・解除経路が必要ですか？")
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            Text("教材・資格・専門家評価の代替ではありません。実際の防御導入は、別の許可された環境で検証してください。").font(.callout).foregroundStyle(.secondary)
        }
    }
    private func phase(_ title:String,_ value:FictionalLearningPhase)->some View {
        VStack(alignment:.leading,spacing:8) {
            Text(title).font(.headline)
            Text("\(value.findings.count) 件の静的な注意点").font(.title3.bold())
            Text("検査 \(value.examined) ／ 除外・未検査 \(value.skipped)").font(.caption)
            if value.incomplete {Text("一部未検査").foregroundStyle(.orange).font(.caption)}
            ForEach(value.findings) { f in
                VStack(alignment:.leading,spacing:3) {
                    Text("\(f.severity) ・ \(f.rule)").font(.caption.weight(.semibold))
                    Text("\(f.fixtureFile):\(f.line)").font(.caption.monospaced())
                    Text(f.reason).font(.callout)
                }.padding(.vertical,3)
            }
            if value.findings.isEmpty {Text("注意点なし（安全の証明ではない）").foregroundStyle(.secondary)}
        }.padding(10).frame(maxWidth:.infinity,alignment:.leading)
    }
}
