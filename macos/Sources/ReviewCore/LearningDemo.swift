import Foundation

/// Fixed fictional scenarios. This model is educational, not a real gateway.
public enum DefenseScenario: String, CaseIterable, Sendable, Identifiable, Hashable {
    case legitimate = "正規の操作"
    case noSession = "本人確認がない"
    case wrongOwner = "別の人のデータ"
    case signupUnverified = "登録確認が不十分"
    case rateLimited = "操作が制限に達した"
    case budgetUnknown = "費用の確認ができない"
    case duplicate = "同じ申請の再実行"
    case temporaryHold = "操作を一時保留"
    case recovered = "保留を解除した後"
    public var id:String { rawValue }
}

public enum LearningStepStatus: String, Sendable, Equatable {
    case pass = "通過（架空）"
    case deny = "停止（架空）"
    case review = "確認が必要（架空）"
    case notEvaluated = "この後は未評価"
}

public struct DefenseLearningStep: Identifiable, Sendable {
    public let name:String
    public let status:LearningStepStatus
    public let explanation:String
    public var id:String { name }
}

public struct DefenseLearningResult: Sendable {
    public let steps:[DefenseLearningStep]
    public let allowed:Bool
    public let explanation:String
    public let normalUse:String
}

public enum DefenseLearning {
    public static func evaluate(_ scenario:DefenseScenario)->DefenseLearningResult {
        // Deliberately uses no IP, real settings, model, credential, or network.
        var steps:[DefenseLearningStep]=[]
        var stopped=false
        func append(_ name:String,_ outcome:LearningStepStatus,_ detail:String) {
            let status:LearningStepStatus = stopped ? .notEvaluated : outcome
            steps.append(.init(name:name,status:status,explanation:stopped ? "前の段階で止まったため、ここは未評価です。" : detail))
            if status == .deny || status == .review { stopped=true }
        }
        append("1. 本人確認", scenario == .noSession ? .deny : .pass,
               scenario == .noSession ? "認証済み本人である情報がないため、操作を許可しません。" : "架空の本人確認が済んだものとして次へ進みます。")
        append("2. 権限・所有者", scenario == .wrongOwner ? .deny : .pass,
               scenario == .wrongOwner ? "ログインしていても他の利用者のデータへの権限がありません。" : "架空のサーバー側権限と所有者が一致しました。")
        append("3. 登録・利用目的", scenario == .signupUnverified ? .review : .pass,
               scenario == .signupUnverified ? "所定の登録確認が未完了。公式の確認経路を案内し、勝手に登録しません。" : "架空の必要な確認が済んだと仮定します。")
        append("4. 操作・全体の制限", scenario == .rateLimited ? .deny : .pass,
               scenario == .rateLimited ? "接続元ではなく、本人・操作・組織やサービス全体の制限で止めます。" : "架空の操作枠に余裕があると仮定します。")
        append("5. 費用予約", scenario == .budgetUnknown ? .review : .pass,
               scenario == .budgetUnknown ? "残り費用や予約の確定が不明。費用の生じる操作を実行しません。" : "架空の費用枠が確認できたと仮定します。")
        append("6. 重複・一時保留", scenario == .duplicate ? .deny : (scenario == .temporaryHold ? .review : .pass),
               scenario == .duplicate ? "同一申請を二重実行しません。" : (scenario == .temporaryHold ? "本人が確認した期限付きの操作保留を尊重します。" : (scenario == .recovered ? "本人確認済みの期限付き保留が解除されたと仮定します。" : "同じ申請の重複や対象操作の保留はないと仮定します。")))
        steps.append(.init(name:"7. 監査と結果",status:.pass,explanation:stopped ? "停止理由の分類と件数を集計する想定です。実際の記録や個人情報はありません。" : "通過の分類と件数を集計する想定です。実際の記録や個人情報はありません。"))
        return .init(steps:steps,allowed:!stopped,
            explanation:stopped ? "この架空の操作は実行されません。拒否されたことは悪意の証拠ではありません。" : "モデル上の通過です。実行・課金・本番変更は行いません。",
            normalUse:"他の正規利用者や不要な操作まで一律に止めず、本人確認・再試行・保留解除の経路を用意します。")
    }
}

public struct FictionalLearningFinding: Identifiable, Sendable {
    public let rule:String
    public let severity:String
    public let fixtureFile:String
    public let line:Int
    public let reason:String
    public var id:String { "\(rule)|\(fixtureFile)|\(line)" }
}

public struct FictionalLearningPhase: Sendable {
    public let findings:[FictionalLearningFinding]
    public let examined:Int
    public let skipped:Int
    public let incomplete:Bool
}

public struct FictionalLearningScan: Sendable {
    public let before:FictionalLearningPhase
    public let after:FictionalLearningPhase
    public let explanation:String
}

public enum ScanLearning {
    private static func put(_ root:URL,_ name:String,_ text:String) throws {
        let file=root.appending(path:name)
        try FileManager.default.createDirectory(at:file.deletingLastPathComponent(),withIntermediateDirectories:true)
        try text.write(to:file,atomically:true,encoding:.utf8)
    }
    private static func fixture(_ root:URL, revised:Bool) throws {
        try put(root,"schema.sql",revised ? "ALTER TABLE fixture_notes ENABLE ROW LEVEL SECURITY;" : "ALTER TABLE fixture_notes DISABLE ROW LEVEL SECURITY;")
        try put(root,"public-config.ts",revised ? "const NEXT_PUBLIC_IDENTIFIER = 'fictional-public-id';" : "const NEXT_PUBLIC_SECRET_TOKEN = 'fictional-placeholder';")
        try put(root,"artifact/index.html","<p>fictional learning fixture</p>")
        if !revised {try put(root,"artifact/.env","NO_REAL_VALUE")}
    }
    private static func phase(_ report:Report)->FictionalLearningPhase {
        .init(findings:report.findings.map{f in
            FictionalLearningFinding(rule:f.rule,severity:f.severity.rawValue,fixtureFile:f.file,line:f.line,reason:f.explanation)
        },examined:report.examined,skipped:report.skipped,incomplete:report.incomplete)
    }
    /// No caller-selected URL: the real scanner reads only these separate synthetic fixtures.
    public static func run() -> FictionalLearningScan? {
        let base=FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appending(path:"release-review-learning-"+UUID().uuidString)
        do {
            try FileManager.default.createDirectory(at:base,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
            defer { try? FileManager.default.removeItem(at:base) }
            let before=base.appending(path:"before"),after=base.appending(path:"after")
            try fixture(before,revised:false);try fixture(after,revised:true)
            return .init(before:phase(Scanner.scan(before)),after:phase(Scanner.scan(after)),
                         explanation:"実際の静的検査を架空の前後2フォルダで行います。コード・設定の実行、実DB、公開状態、ウイルス検知は未検査。検知が減っても安全の証明ではありません。")
        } catch { return nil }
    }
}
