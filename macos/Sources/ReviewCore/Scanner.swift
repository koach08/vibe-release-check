import Foundation
import Darwin

public enum Severity: String, Codable, Sendable { case important = "重要", review = "要確認" }
public struct Finding: Identifiable, Codable, Sendable, Equatable {
    public let id = UUID()
    public let severity: Severity
    public let rule: String
    public let file: String
    public let line: Int
    public let explanation: String
}
public struct Report: Sendable {
    public var findings: [Finding] = []
    public var examined = 0
    public var skipped = 0
    public var incomplete = false
    public var notes:[String] = []
    public init(){}
}
public enum Scanner {
    public static let maxFiles=3000, maxBytes=1_048_576, maxTotal=30_000_000
    static let extensions:Set<String> = ["swift","ts","tsx","js","jsx","mjs","cjs","py","rb","go","rs","java","kt","json","yaml","yml","toml","sql","sh","html","md","xml","plist","properties","conf","ini"]
    static let omitted:Set<String> = [".git",".ssh",".gnupg",".aws",".config",".claude",".codex","node_modules",".next","dist","build","target",".build","vendor",".venv","venv",".cache",".idea",".vscode","coverage","Pods","DerivedData","__pycache__"]
    struct Rule {
        let id:String; let severity:Severity; let pattern:String; let explanation:String
    }
    static let rules:[Rule] = [
        .init(id:"embedded-secret",severity:.important,pattern:#"(?i)-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9_]{30,}|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{25,}|\bAKIA[A-Z0-9]{16}\b"#,explanation:"秘密鍵または認証トークンに似た形式。実際の値は表示しません。ダミーか確認し、本物なら失効・再発行を検討。"),
        .init(id:"public-secret-variable",severity:.important,pattern:#"(?i)\b(?:NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|ADMIN_KEY|PASSWORD)[A-Z0-9_]*"#,explanation:"公開バンドルに入る環境変数名と秘密権限の組合せ。公開キーとサーバー専用秘密を確認。"),
        .init(id:"service-role-reference",severity:.review,pattern:#"(?i)\b(?:SUPABASE_SERVICE_ROLE_KEY|service_role_key)\b"#,explanation:"サービス権限はサーバー内に限定し、利用者側バンドル・ログに出ていないか確認。"),
        .init(id:"dangerous-render",severity:.review,pattern:#"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|eval\s*\()"#,explanation:"外部入力が到達する場合に危険。信頼境界、無害化、入力値の制限を確認。"),
        .init(id:"credential-log",severity:.review,pattern:#"(?i)\b(?:console\.log|print|logger\.(?:info|debug))\s*\([^\n]*(?:password|apiKey|access_token|authorization|secret)"#,explanation:"ログ式に機密情報らしい名前がある。値のマスキング、記録範囲を確認。"),
        .init(id:"rls-disabled",severity:.important,pattern:#"(?i)\bdisable\s+row\s+level\s+security\b"#,explanation:"RLS無効化SQL。意図、対象、認可と公開範囲の確認が必要。"),
        .init(id:"wildcard-cors",severity:.review,pattern:#"(?i)Access-Control-Allow-Origin[\x22\x27\s:]+[\x22\x27]?\*"#,explanation:"ワイルドカードCORSの可能性。認証付きAPI・公開データに適した設定か確認。")
    ]
    public static func redactedPath(_ text:String)->String {
        guard let rule=rules.first,let regex=try? NSRegularExpression(pattern:rule.pattern) else{return "[path omitted]"}
        return regex.stringByReplacingMatches(in:text,range:NSRange(text.startIndex...,in:text),withTemplate:"[redacted]")
    }
    /// Open every relative path component without following symlinks, then read bounded regular file.
    static func safeRead(rootFD:Int32, relative:String, limit:Int) -> String? {
        let parts=relative.split(separator:"/",omittingEmptySubsequences:false).map(String.init)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else{return nil}
        var fd=dup(rootFD); guard fd>=0 else{return nil}
        defer {close(fd)}
        for (i,p) in parts.enumerated() {
            let next=p.withCString { openat(fd,$0,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|(i==parts.count-1 ? 0:O_DIRECTORY)) }
            guard next>=0 else{return nil}; close(fd);fd=next
        }
        var st=stat();guard fstat(fd,&st)==0,(st.st_mode & S_IFMT)==S_IFREG,st.st_nlink==1,st.st_size>=0,st.st_size<=limit else{return nil}
        var bytes=[UInt8](repeating:0,count:Int(st.st_size));var offset=0
        while offset<bytes.count {
            let remaining=bytes.count-offset
            let n=bytes.withUnsafeMutableBytes { read(fd,$0.baseAddress!.advanced(by:offset),remaining) }
            if n<=0{return nil};offset+=n
        }
        // Growing files are not silently treated as complete.
        var extra:UInt8=0;guard read(fd,&extra,1)==0,!bytes.contains(0) else{return nil}
        return String(bytes:bytes,encoding:.utf8)
    }
    public static func scan(_ root:URL) -> Report {
        var report=Report()
        let rootPath=root.standardizedFileURL.path
        let home=FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.path
        let protected:Set<String> = ["/","/Users","/System","/Library","/Applications","/Volumes",home,home+"/Library",home+"/Desktop",home+"/Documents",home+"/Downloads",home+"/Pictures"]
        guard root.isFileURL,!protected.map({$0.lowercased()}).contains(rootPath.lowercased()) else{report.incomplete=true;report.notes=["広範囲のフォルダは選択できません。自作プロジェクトを1つ選択してください。"];return report}
        let keys:Set<URLResourceKey>=[.isRegularFileKey,.isDirectoryKey,.isSymbolicLinkKey,.fileSizeKey,.isHiddenKey]
        guard let values=try? root.resourceValues(forKeys:keys),values.isDirectory==true,values.isSymbolicLink != true,
              root.resolvingSymlinksInPath().standardizedFileURL.path==rootPath else{report.incomplete=true;report.notes=["通常のローカルフォルダのみ対象です。シンボリックリンクの経路は対象外。"];return report}
        let rootFD=rootPath.withCString{open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard rootFD>=0 else{report.incomplete=true;report.notes=["読み取り権限がありません。"];return report};defer{close(rootFD)}
        var enumerationFailed=false
        guard let en=FileManager.default.enumerator(at:root,includingPropertiesForKeys:Array(keys),options:[],errorHandler:{_,_ in enumerationFailed=true;return true}) else{report.incomplete=true;return report}
        let compiled=rules.compactMap{r -> (Rule,NSRegularExpression)? in guard let re=try? NSRegularExpression(pattern:r.pattern) else{return nil};return(r,re)}
        var total=0, visits=0
        for case let u as URL in en {
            visits+=1
            if visits>maxFiles*3 || report.examined>=maxFiles || total>=maxTotal || report.findings.count>=500 {
                report.incomplete=true;report.notes.append("点検上限に達しました。残りは未検査です。");break
            }
            guard let v=try? u.resourceValues(forKeys:keys) else{report.skipped+=1;report.incomplete=true;continue}
            let path=u.standardizedFileURL.path
            guard path.hasPrefix(rootPath+"/") else{report.skipped+=1;report.incomplete=true;en.skipDescendants();continue}
            let rel=String(path.dropFirst(rootPath.count+1)),name=u.lastPathComponent
            if v.isSymbolicLink==true || omitted.contains(name) || name.hasSuffix(".app") {report.skipped+=1;en.skipDescendants();continue}
            if v.isDirectory==true {if name.hasPrefix("."){report.skipped+=1;en.skipDescendants()};continue}
            guard v.isRegularFile==true else{report.skipped+=1;continue}
            // Secret files are identified by name only, never read.
            if name.hasPrefix(".env") && !name.hasSuffix(".example") {
                report.findings.append(.init(severity:.review,rule:"local-env-file",file:redactedPath(rel),line:1,explanation:"環境設定ファイル。公開対象から除外されているか確認（内容は読み取っていません）。"));report.skipped+=1;continue
            }
            guard extensions.contains(u.pathExtension.lowercased()),let size=v.fileSize,size<=maxBytes,total+size<=maxTotal else{report.skipped+=1;continue}
            guard let text=safeRead(rootFD:rootFD,relative:rel,limit:min(maxBytes,maxTotal-total)) else{report.skipped+=1;report.incomplete=true;continue}
            total+=text.utf8.count;report.examined+=1
            for (i,line) in text.split(separator:"\n",omittingEmptySubsequences:false).enumerated() {
                let s=String(line),range=NSRange(s.startIndex...,in:s)
                for (r,re) in compiled where re.firstMatch(in:s,range:range) != nil {
                    if report.findings.count<500{report.findings.append(.init(severity:r.severity,rule:r.id,file:redactedPath(rel),line:i+1,explanation:r.explanation))}
                }
            }
        }
        if enumerationFailed{report.incomplete=true;report.notes.append("読み取れない範囲があります。")}
        report.notes.append("未検査：実際の侵入、マルウェア検出、CVE照合、認証/RLSの実動作、サーバーログ、外部サービス、リンク・バイナリ・大容量/除外ファイル。")
        return report
    }
}
