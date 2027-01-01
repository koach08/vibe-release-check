import XCTest
@testable import ReviewCore
final class ScannerTests:XCTestCase{
 func testSynthetic()throws{
  let root=FileManager.default.temporaryDirectory.appending(path:UUID().uuidString);try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true)
  let content="NEXT_PUBLIC_SECRET_TOKEN = 'fixture'\nconsole.log(password)\nALTER TABLE test DISABLE ROW LEVEL SECURITY;\n-----BEGIN PRIVATE KEY-----"
  try content.write(to:root.appending(path:"fixture.ts"),atomically:true,encoding:.utf8)
  try "secret sentinel".write(to:root.appending(path:".env"),atomically:true,encoding:.utf8)
  try FileManager.default.createDirectory(at:root.appending(path:"node_modules"),withIntermediateDirectories:true)
  try content.write(to:root.appending(path:"node_modules/ignored.ts"),atomically:true,encoding:.utf8)
  try FileManager.default.createSymbolicLink(at:root.appending(path:"outside.ts"),withDestinationURL:root.appending(path:"fixture.ts"))
  let r=Scanner.scan(root.resolvingSymlinksInPath());XCTAssertEqual(r.examined,1);XCTAssertEqual(r.findings.count,5);XCTAssertFalse(r.findings.contains{$0.file.contains("ignored")||$0.file.contains("outside")});XCTAssertGreaterThanOrEqual(r.skipped,3)
  let export=String(data:try JSONEncoder().encode(r.findings),encoding:.utf8)!;XCTAssertFalse(export.contains("secret sentinel"));XCTAssertFalse(export.contains("PRIVATE KEY-----"));XCTAssertFalse(export.contains("fixture'"))
 }
 func testRootBlock(){let r=Scanner.scan(FileManager.default.homeDirectoryForCurrentUser);XCTAssertTrue(r.incomplete);XCTAssertEqual(r.examined,0)}
}
extension ScannerTests {
 func testMail(){let r=MailReview.inspect("From: fake@one.test\nReply-To: fake@two.test\nAuthentication-Results: fake; dmarc=fail\n\nhttp://fake.test/path?token=privatefixture");XCTAssertEqual(r.findings.count,3);XCTAssertFalse(r.notes.joined().contains("privatefixture"))}
 func testMailMultipart(){let r=MailReview.inspect("From: a@one.test\nContent-Type: multipart/mixed\n\nhttp://fake.test");XCTAssertTrue(r.notes.contains{$0.contains("未検査")});XCTAssertFalse(r.findings.contains{$0.contains("HTTP")})}
}
extension ScannerTests {
 func testExclusionsAndBoundaries()throws {
  let fm=FileManager.default,r=fm.temporaryDirectory.appending(path:UUID().uuidString).resolvingSymlinksInPath()
  try fm.createDirectory(at:r,withIntermediateDirectories:true);let root=r.resolvingSymlinksInPath()
  let outside=fm.temporaryDirectory.appending(path:UUID().uuidString)
  try "NEXT_PUBLIC_SECRET_TOKEN".write(to:outside,atomically:true,encoding:.utf8)
  try fm.linkItem(at:outside,to:root.appending(path:"hardlink.ts"))
  try fm.createDirectory(at:root.appending(path:".ssh"),withIntermediateDirectories:true)
  try "NEXT_PUBLIC_SECRET_TOKEN".write(to:root.appending(path:".ssh/hidden.ts"),atomically:true,encoding:.utf8)
  try Data(repeating:65,count:Scanner.maxBytes+1).write(to:root.appending(path:"large.ts"))
  try Data([0,1,2,3]).write(to:root.appending(path:"binary.ts"))
  let report=Scanner.scan(root);XCTAssertEqual(report.examined,0);XCTAssertTrue(report.findings.isEmpty);XCTAssertGreaterThanOrEqual(report.skipped,4)
 }
 func testMailFile()throws {
  let f=FileManager.default.temporaryDirectory.appending(path:UUID().uuidString+".eml")
  try "From: fake@one.test\nReply-To: fake@two.test\n\nhttp://fake.test".write(to:f,atomically:true,encoding:.utf8)
  XCTAssertEqual(MailReview.readFile(f).findings.count,3)
 }
}
extension ScannerTests {func testPathRedaction(){let fixture="ghp_" + String(repeating:"A",count:35);XCTAssertEqual(Scanner.redactedPath("src/"+fixture+".ts"),"src/[redacted].ts")}}
