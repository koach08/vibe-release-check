import XCTest
@testable import ReviewCore

final class LearningTests:XCTestCase {
    func testFictionalStaticBeforeAfter() {
        guard let r=ScanLearning.run() else{return XCTFail("fictional fixture unavailable")}
        let rules=Set(r.before.findings.map{$0.rule})
        XCTAssertTrue(rules.contains("rls-disabled"))
        XCTAssertTrue(rules.contains("public-secret-variable"))
        XCTAssertTrue(rules.contains("local-env-file"))
        XCTAssertEqual(r.after.findings.count,0)
        XCTAssertFalse(r.before.findings.map{$0.reason}.joined().contains("NO_REAL_VALUE"))
        XCTAssertFalse(r.before.findings.map{$0.fixtureFile}.joined().contains("release-review-learning-"))
    }
    func testLegitimateAndRecovered() {
        for s in [DefenseScenario.legitimate,.recovered] {
            let r=DefenseLearning.evaluate(s)
            XCTAssertTrue(r.allowed);XCTAssertEqual(r.steps.count,7)
            XCTAssertTrue(r.steps.allSatisfy{$0.status == .pass})
        }
    }
    func testStopsAtMissingAuthAndScope() {
        let a=DefenseLearning.evaluate(.noSession)
        XCTAssertFalse(a.allowed);XCTAssertEqual(a.steps[0].status,.deny)
        XCTAssertTrue(a.steps.dropFirst().dropLast().allSatisfy{$0.status == .notEvaluated});XCTAssertEqual(a.steps.last?.status,.pass)
        let b=DefenseLearning.evaluate(.wrongOwner)
        XCTAssertEqual(b.steps[0].status,.pass);XCTAssertEqual(b.steps[1].status,.deny)
    }
    func testUnknownBudgetAndTemporaryHold() {
        let r=DefenseLearning.evaluate(.budgetUnknown)
        XCTAssertFalse(r.allowed);XCTAssertEqual(r.steps[4].status,.review)
        XCTAssertEqual(r.steps[5].status,.notEvaluated)
        let h=DefenseLearning.evaluate(.temporaryHold)
        XCTAssertFalse(h.allowed);XCTAssertEqual(h.steps[5].status,.review)
        XCTAssertTrue(h.normalUse.contains("正規利用者"))
    }
    func testSignupRateDuplicate() {
        for s in [DefenseScenario.signupUnverified,.rateLimited,.duplicate] {
            let r=DefenseLearning.evaluate(s)
            XCTAssertFalse(r.allowed);XCTAssertTrue(r.steps.contains{$0.status == .deny || $0.status == .review})
        }
    }
}
