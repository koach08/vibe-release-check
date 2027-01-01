import Foundation

/// Fictional examples only: no fields accept an address, token, user ID, key, or URL.
public enum SignupLessonScenario: String, CaseIterable, Identifiable, Sendable, Hashable {
    case healthy = "必要な証拠がそろった架空例"
    case ipMismatch = "接続元が一致しない"
    case uiOnly = "画面だけにCAPTCHAがある"
    case rateGap = "接続元単位でしか制限しない"
    case staleJWT = "古いトークンの停止が未検証"
    case activeGuard = "確認済み対象だけ保留中"
    case expiredGuard = "保留の期限が到来した"
    case wideAccess = "別の所有者のデータを要求"
    case keyExposure = "サービス鍵の扱いが未確認"
    public var id: String { rawValue }
}

public enum LessonFindingLevel: String, Sendable {
    case supported = "架空の証拠あり"
    case missing = "不足・要検証"
    case review = "要レビュー"
}

public struct SignupLessonCheck: Identifiable, Sendable {
    public let id: String
    public let title: String
    public let status: LessonFindingLevel
    public let observation: String
    public let nextCheck: String
}

public struct SignupLessonResult: Sendable {
    public let checks: [SignupLessonCheck]
    public let conclusion: String
    public let normalUse: String
    public let reviewRule: String
    public var needsReview: Bool { checks.contains { $0.status != .supported } }
}

public enum SignupDefenseLearning {
    /// A fixed abstract time-bound model, not a mechanism for adding or revoking a real block.
    /// Tick 0 is the review start; tick 2 is the expiry. No real duration is prescribed.
    static func fictionalGuard(confirmed: Bool, sameSubject: Bool, tick: Int) -> Bool {
        confirmed && sameSubject && tick >= 0 && tick < 2
    }

    public static func evaluate(_ scenario: SignupLessonScenario) -> SignupLessonResult {
        let mismatch = scenario == .ipMismatch
        let uiOnly = scenario == .uiOnly
        let rateGap = scenario == .rateGap
        let jwtGap = scenario == .staleJWT
        let active = scenario == .activeGuard
        let expired = scenario == .expiredGuard
        let ownershipGap = scenario == .wideAccess
        let keyGap = scenario == .keyExposure
        let tick = expired ? 2 : 1
        let guarded = fictionalGuard(confirmed: active || expired, sameSubject: true, tick: tick)
        let otherGuarded = fictionalGuard(confirmed: active || expired, sameSubject: false, tick: tick)
        let checks: [SignupLessonCheck] = [
            .init(id:"source", title:"接続元は本人を証明しない", status:mismatch ? .review : .supported,
                  observation:mismatch ? "接続元の不一致だけを観測。人物や同一攻撃者の特定ではありません。" : "架空の記録は接続元・認証結果・実際の操作結果を分けて保持。",
                  nextCheck:"失敗の件数・期間・操作・結果を照合。設定済みしきい値は運用影響に合わせ、根拠のない人物帰属をしない。"),
            .init(id:"challenge", title:"登録チャレンジのサーバー強制", status:uiOnly ? .missing : .supported,
                  observation:uiOnly ? "画面にCAPTCHAが見えるだけ。公式の認証サービス側で無効・未検証トークンを拒否する証拠がありません。" : "架空の認証サービス側でチャレンジ検証・拒否・通常登録を確認済みと仮定。",
                  nextCheck:"許可された試験環境で未検証・無効・期限切れの登録が拒否され、有効な登録は成功することを確認。UI表示だけで合格にしない。"),
            .init(id:"limits", title:"操作制限の複数レイヤー", status:rateGap ? .missing : .supported,
                  observation:rateGap ? "接続元だけの制限では共有回線の誤停止や他の接続元の見落としが残ります。" : "接続元・アカウント・操作・サービス全体の制限を別々に試験した想定。",
                  nextCheck:"設定した制限・観測期間・対象操作・試験結果を記録。正常な利用を継続できるか、全体費用と誤停止も確認。"),
            .init(id:"jwt", title:"認証停止と既発行トークン", status:jwtGap ? .missing : .supported,
                  observation:jwtGap ? "新規認証の停止は確認済みだが、古いJWTの期限と既発行トークンによるアクセスは未検証。" : "短い有効期間、認証停止・更新の拒否、既存トークンへの必要なサーバー側拒否を区別した想定。",
                  nextCheck:"認証プロバイダーの正式な停止操作、短い期限、更新拒否、有効期限までの許可範囲を別々に確認。クライアント側の表示に依存しない。"),
            .init(id:"target", title:"確認済み対象だけの期限付き保留", status:active || expired ? .review : .supported,
                  observation:active || expired ? "架空の対象 \(guarded ? "保留中" : "期限到来・保留解除")／他の利用者 \(otherGuarded ? "保留" : "通常利用")。" : "根拠なくアカウントや全体を停止しない。",
                  nextCheck:"根拠・対象範囲・承認・見直し期限・記録を残し、期限前後・他の利用者・ロールバックを検証。理由なく延長しない。"),
            .init(id:"owner", title:"所有者とデータアクセス制御", status:ownershipGap ? .missing : .supported,
                  observation:ownershipGap ? "本人確認だけでは他人のデータへの権限を証明できません。行レベルの権限試験が不足。" : "架空のRLSと所有者確認により別の利用者の読み書きを拒否する想定。",
                  nextCheck:"合成の別ユーザーで読取・書込・関数の権限を検証。公開用ロールに不要な権限を付与しない。"),
            .init(id:"keys", title:"秘密鍵の失効・サービス認証の分離", status:keyGap ? .missing : .supported,
                  observation:keyGap ? "旧鍵の失効証拠がなく、クライアントとサーバー専用の権限が分離されているか未確認。" : "架空の旧鍵は失効、サーバー専用権限を分離し、代替の最小権限経路を確認した想定。",
                  nextCheck:"権限・失効・旧鍵を拒否する試験・代替経路を確認。鍵の値は表示せず、承認された操作だけを行う。")
        ]
        return .init(checks:checks,
                     conclusion:"この判定は固定の架空教材です。実サイト、安全性、人物の帰属は未検査。未検証項目があれば証拠を追加します。",
                     normalUse:"正規利用者の登録・利用を一律に止めず、誤判定の見直し・復旧経路を準備します。",
                     reviewRule:"発生時刻・対象操作・観測事実・確認結果・承認・期限・戻し方を最小限の監査記録に残す。秘密や生ログを公開しない。")
    }
}
