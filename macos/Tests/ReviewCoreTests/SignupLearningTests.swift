import XCTest
@testable import ReviewCore

final class SignupLearningTests: XCTestCase {
    func testCompleteEvidenceIsNotSafetyGuarantee() {
        let r = SignupDefenseLearning.evaluate(.healthy)
        XCTAssertEqual(r.checks.count, 7)
        XCTAssertFalse(r.needsReview)
        XCTAssertTrue(r.conclusion.contains("未検査"))
        XCTAssertTrue(r.normalUse.contains("一律に止めず"))
    }
    func testMismatchIsNotAttribution() {
        let r = SignupDefenseLearning.evaluate(.ipMismatch)
        let c = r.checks.first { $0.id == "source" }
        XCTAssertEqual(c?.status, .review)
        XCTAssertTrue(c?.observation.contains("特定ではありません") == true)
        XCTAssertTrue(c?.nextCheck.contains("しきい値") == true)
    }
    func testIncompleteControlsRequireEvidence() {
        for (scenario,id) in [(SignupLessonScenario.uiOnly,"challenge"),(.rateGap,"limits"),(.staleJWT,"jwt"),(.wideAccess,"owner"),(.keyExposure,"keys")] {
            let r = SignupDefenseLearning.evaluate(scenario)
            XCTAssertTrue(r.needsReview)
            XCTAssertEqual(r.checks.filter { $0.status == .missing }.map(\.id), [id])
            XCTAssertFalse(r.checks.first { $0.id == id }?.nextCheck.isEmpty ?? true)
        }
    }
    func testExactGuardBoundaryAndOtherUsers() {
        XCTAssertFalse(SignupDefenseLearning.fictionalGuard(confirmed:false,sameSubject:true,tick:1))
        XCTAssertFalse(SignupDefenseLearning.fictionalGuard(confirmed:true,sameSubject:false,tick:1))
        XCTAssertFalse(SignupDefenseLearning.fictionalGuard(confirmed:true,sameSubject:true,tick:-1))
        XCTAssertTrue(SignupDefenseLearning.fictionalGuard(confirmed:true,sameSubject:true,tick:1))
        XCTAssertFalse(SignupDefenseLearning.fictionalGuard(confirmed:true,sameSubject:true,tick:2))
        XCTAssertTrue(SignupDefenseLearning.evaluate(.activeGuard).checks.first{ $0.id == "target" }!.observation.contains("保留中／他の利用者 通常利用"))
        XCTAssertTrue(SignupDefenseLearning.evaluate(.expiredGuard).checks.first{ $0.id == "target" }!.observation.contains("期限到来・保留解除／他の利用者 通常利用"))
    }
    func testAllScenariosHaveActionableChecksAndRollback() {
        XCTAssertEqual(SignupLessonScenario.allCases.count,9)
        for scenario in SignupLessonScenario.allCases {
            let r = SignupDefenseLearning.evaluate(scenario)
            XCTAssertEqual(Set(r.checks.map(\.id)).count,7)
            XCTAssertTrue(r.checks.allSatisfy { !$0.nextCheck.isEmpty })
            XCTAssertTrue(r.reviewRule.contains("期限"))
            XCTAssertTrue(r.reviewRule.contains("戻し方"))
        }
    }
}
