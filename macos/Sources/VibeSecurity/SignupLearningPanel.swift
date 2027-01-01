import SwiftUI
import ReviewCore

struct SignupLearningPanel: View {
    @State private var scenario: SignupLessonScenario = .healthy
    var body: some View {
        VStack(alignment:.leading, spacing:12) {
            Text("架空の登録・認証・データ保護の点検。実際のAPIや認証情報は入力できません。").foregroundStyle(.secondary)
            Picker("登録防御の架空状況", selection:$scenario) {
                ForEach(SignupLessonScenario.allCases) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.menu)
            let result = SignupDefenseLearning.evaluate(scenario)
            Label(result.needsReview ? "架空教材：要確認項目あり" : "架空教材：証拠の例", systemImage:result.needsReview ? "exclamationmark.triangle" : "checkmark.circle")
                .font(.headline).foregroundStyle(result.needsReview ? Color.orange : Color.teal)
            ForEach(result.checks) { item in
                VStack(alignment:.leading, spacing:5) {
                    HStack(alignment:.firstTextBaseline) {
                        Text(item.title).font(.headline)
                        Spacer()
                        Text(item.status.rawValue).font(.caption.weight(.semibold))
                            .foregroundStyle(item.status == .supported ? Color.teal : Color.orange)
                    }
                    Text("観測："+item.observation).font(.callout)
                    Text("次の確認："+item.nextCheck).font(.callout).foregroundStyle(.secondary)
                }.padding(.vertical,4)
                Divider()
            }
            Text(result.normalUse).font(.callout)
            Text(result.reviewRule).font(.callout)
            Text(result.conclusion).font(.caption).foregroundStyle(.secondary)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
}
