import Foundation
import Darwin
public struct MailReview:Sendable {
 public var findings:[String]=[]
 public var notes:[String]=[]
 public init(){}
 public static func inspect(_ text:String)->MailReview {
  var r=MailReview();let normalized=text.replacingOccurrences(of:"\r\n",with:"\n")
  let pieces=normalized.components(separatedBy:"\n\n")
  guard let header=pieces.first,header.utf8.count<=64_000,pieces.count>=2 else{r.notes=["形式を確認できません。未検査。"];return r}
  var hs:[String:String]=[:];var key=""
  for l in header.components(separatedBy:"\n"){
   if l.hasPrefix(" ")||l.hasPrefix("\t"){if !key.isEmpty{hs[key,default:""]+=" "+l};continue}
   guard let i=l.firstIndex(of:":") else{continue};key=l[..<i].lowercased();hs[key,default:""] += String(l[l.index(after:i)...])+" "
  }
  func domains(_ s:String)->Set<String>{let re=try! NSRegularExpression(pattern:#"(?i)@([a-z0-9.-]+\.[a-z]{2,})"#);return Set(re.matches(in:s,range:NSRange(s.startIndex...,in:s)).compactMap{Range($0.range(at:1),in:s).map{String(s[$0]).lowercased()}})}
  let from=domains(hs["from"] ?? ""),reply=domains(hs["reply-to"] ?? "")
  if !from.isEmpty && !reply.isEmpty && from.isDisjoint(with:reply){r.findings.append("FromとReply-Toのドメインが異なる。正当な代理配信でも起こるため、送信元を別経路で確認。")}
  let auth=(hs["authentication-results"] ?? "").lowercased()
  if auth.isEmpty{r.findings.append("Authentication-Resultsヘッダなし。認証結果未確認。")}
  if auth.contains("spf=fail")||auth.contains("dkim=fail")||auth.contains("dmarc=fail"){r.findings.append("認証失敗を示すヘッダ文字列あり。ヘッダ自体の信頼性は別途確認。")}
  let ct=(hs["content-type"] ?? "text/plain").lowercased(), enc=(hs["content-transfer-encoding"] ?? "").lowercased()
  if ct.contains("multipart") || !ct.contains("text/plain") || enc.contains("base64") || enc.contains("quoted-printable"){r.notes.append("添付・HTML・MIME/符号化本文は未検査。開かず実行しません。")}
  else {
   let body=pieces.dropFirst().joined(separator:"\n\n")
   let re=try! NSRegularExpression(pattern:#"(?i)https?://[^\s<>\x22]+ "#.trimmingCharacters(in:.whitespaces))
   let matches=re.matches(in:body,range:NSRange(body.startIndex...,in:body))
   if !matches.isEmpty{r.notes.append("本文にURLらしい文字列 \(matches.count) 件。リンクは開かず、URL全文・クエリは表示しません。")}
   for m in matches.prefix(100){guard let rr=Range(m.range,in:body),let u=URLComponents(string:String(body[rr])) else{continue};if u.scheme?.lowercased()=="http"{r.findings.append("暗号化されていないHTTPリンクらしい文字列。アクセスしないで確認。")};if u.user != nil || u.host?.contains("xn--")==true{r.findings.append("紛らわしい形式のURLらしい文字列。実際の送信元・ドメインを別経路で確認。")}}
  }
  r.findings=Array(Set(r.findings)).sorted()
  r.notes.append("オフラインの兆候のみ。送信元認証の真正性、ウイルス、リンク先、添付は未検査。詐欺の確証ではありません。")
  return r
 }
 public static func readFile(_ u:URL)->MailReview {
  guard u.pathExtension.lowercased()=="eml" else{var r=MailReview();r.notes=[".emlのみ対象"];return r}
  let folder=u.deletingLastPathComponent()
  let fd=folder.path.withCString{open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
  guard fd>=0 else{var r=MailReview();r.notes=["読み取り不可"];return r};defer{close(fd)}
  guard let s=Scanner.safeRead(rootFD:fd,relative:u.lastPathComponent,limit:256_000) else{var r=MailReview();r.notes=["読み取り不可、サイズ上限、リンクまたは符号化形式。未検査。"];return r}
  return inspect(s)
 }
}
