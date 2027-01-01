import SwiftUI
import ReviewCore
import AppKit
struct ContentView: View {
 enum Tab:String,CaseIterable {case scan="点検", checklist="公開前チェック", incidents="インシデント記録", learn="学習ガイド", device="端末の保護", mail="メールの兆候"; var icon:String{switch self{case .scan:"scope";case .checklist:"checklist";case .incidents:"clock.arrow.circlepath";case .learn:"book.closed";case .device:"desktopcomputer";case .mail:"envelope.badge.shield.half.filled"}}}
 @State private var tab:Tab? = .scan
 @State private var report:Report?
 @State private var scanning=false
 @State private var project=""
 @State private var checks:Set<Int>=[]
 @State private var incidentType="未確認"
 @State private var incidentControl="確認中"
 @State private var incidentImpact="未確認"
 @State private var incidentNotes=""
 @State private var incidentError=false
 @State private var incidents:[Incident]=[]
 @State private var mail:MailReview?
 @State private var gatekeeper="未確認"
 let items=["秘密鍵がリポジトリや配布物に入っていない","公開キーと秘密・サービス権限を区別した","認証・RLSを架空の別利用者で試験した","アクセス権限を最小限にした","依存の脆弱性を公式情報で確認した","ログに秘密・個人情報を残していない","バックアップと復元を試験した","配布権限・署名・公証、更新/切り戻しを確認した","AIの読取範囲を限定し、実行・書込は必要時に明示承認","操作結果と権限履歴を記録し、AIに秘密を渡さない","公開APIの認証トークン拒否、RLS、登録回数制限を架空ユーザーで検証した","コメント・メール・フィードバックの文字列をAIへの命令として扱わず、外部操作の権限を分離した"]
 var body:some View {
  NavigationSplitView{
   List(selection:$tab){ForEach(Tab.allCases,id:\.self){Label($0.rawValue,systemImage:$0.icon).tag($0)}}
    .navigationTitle("Release Review").navigationSplitViewColumnWidth(min:190,ideal:210)
  }detail:{
   ScrollView{
    VStack(alignment:.leading,spacing:20){
     Text("LOCAL • READ ONLY").font(.caption.weight(.semibold)).foregroundStyle(.teal)
     switch tab ?? .scan {case .scan:scanView;case .checklist:checklistView;case .incidents:incidentView;case .learn:learningView;case .device:deviceView;case .mail:mailView}
    }.padding(32).frame(maxWidth:820,alignment:.leading)
   }
  }.toolbar{ToolbarItem{Button("フォルダを選択",systemImage:"folder"){choose()}.disabled(scanning)}}
  .onAppear{if let data=IncidentStore.load(){incidents=data}else{incidentError=true}}
 }
 func choose(){
  let p=NSOpenPanel();p.canChooseDirectories=true;p.canChooseFiles=false;p.allowsMultipleSelection=false;p.resolvesAliases=false;p.message="自作プロジェクトを1つ選んでください。読み取り専用です。"
  guard p.runModal() == .OK,let u=p.url else{return}
  project=Scanner.redactedPath(u.lastPathComponent);report=nil;scanning=true;tab = .scan
  Task {let result=await Task.detached(priority:.userInitiated){Scanner.scan(u)}.value;report=result;scanning=false}
 }
 @ViewBuilder var scanView:some View{
  Text("公開する前に、見落としを減らす。").font(.system(size:30,weight:.bold))
  Text("自作プロジェクトの静的な読み取り点検です。ウイルス対策・侵入検知・安全性の保証ではありません。ネット送信、削除、設定変更を行いません。相対ファイル名も機密になる場合があります。共有前にご確認ください。").foregroundStyle(.secondary)
  Button("自作プロジェクトを選択",systemImage:"folder.badge.plus"){choose()}.buttonStyle(.borderedProminent).tint(.teal).disabled(scanning)
  if scanning{ProgressView("読み取り点検中…")}
  if let r=report{
   GroupBox{HStack(spacing:30){stat("重要",r.findings.filter{$0.severity == .important}.count,.orange);stat("要確認",r.findings.filter{$0.severity == .review}.count,.teal);stat("検査ファイル",r.examined,.primary);stat("除外・スキップ",r.skipped,.secondary)}.padding(8)}label:{Text(project).font(.headline)}
   if r.incomplete{Label("一部未検査。結果を完全とはみなさないでください。",systemImage:"exclamationmark.triangle").foregroundStyle(.orange)}
   if r.findings.isEmpty{Text("この規則に該当する候補はありません。安全の証明ではありません。").foregroundStyle(.secondary)}
   ForEach(r.findings){f in GroupBox{VStack(alignment:.leading,spacing:7){HStack{Text(f.severity.rawValue).foregroundStyle(f.severity == .important ? .orange:.teal).bold();Text(f.rule).font(.system(.caption,design:.monospaced))};Text("\(f.file) : \(f.line) 行").font(.system(.caption,design:.monospaced)).textSelection(.enabled);Text(f.explanation).foregroundStyle(.secondary)}.frame(maxWidth:.infinity,alignment:.leading).padding(4)}}
   ForEach(r.notes,id:\.self){Text($0).font(.callout).foregroundStyle(.secondary)}
  }
 }
 func stat(_ label:String,_ n:Int,_ color:Color)->some View{VStack(alignment:.leading){Text(n.formatted()).font(.system(size:28,weight:.semibold,design:.monospaced)).foregroundStyle(color);Text(label).font(.caption).foregroundStyle(.secondary)}}
 var checklistView:some View{VStack(alignment:.leading,spacing:12){Text("公開前チェック").font(.largeTitle.bold());Text("本人の手動チェックです。自動検証ではありません。").foregroundStyle(.secondary);ProgressView(value:Double(checks.count),total:Double(items.count));ForEach(items.indices,id:\.self){i in Toggle(items[i],isOn:Binding(get:{checks.contains(i)},set:{if $0{checks.insert(i)}else{checks.remove(i)}}))};Text("チェックはアプリ終了時にリセット。").font(.caption).foregroundStyle(.secondary)}}
 var incidentView:some View{VStack(alignment:.leading,spacing:12){Text("インシデント台帳").font(.largeTitle.bold());Text("観測事実と推測を区別。秘密・個人情報を記録しないでください。端末内保存のみ。").foregroundStyle(.secondary)
  Picker("観測",selection:$incidentType){ForEach(["未確認","アクセス試行","アクセス成功を確認","誤検知を確認"],id:\.self){Text($0)}}
  Picker("対応",selection:$incidentControl){ForEach(["確認中","対処を検討","対処済み","経過観察"],id:\.self){Text($0)}}
  Picker("影響",selection:$incidentImpact){ForEach(["未確認","影響なしを確認","影響を確認"],id:\.self){Text($0)}}
  TextField("確認した事実・次の確認（秘密、個人情報は禁止）",text:$incidentNotes).textFieldStyle(.roundedBorder)
  Button("記録を保存"){let record=Incident(observation:incidentType,action:incidentControl,impact:incidentImpact,note:String(incidentNotes.prefix(1000)));let next=incidents+[record];if IncidentStore.save(next){incidents=next;incidentNotes="";incidentError=false}else{incidentError=true}}.buttonStyle(.borderedProminent).disabled(incidentNotes.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty || incidents.count >= 200)
  if incidentError{Text("端末内への保存に失敗しました。設定は変更していません。").foregroundStyle(.orange)}
  ForEach(incidents.reversed()){i in GroupBox{VStack(alignment:.leading){Text(i.date.formatted()).font(.caption);Text("\(i.observation) • \(i.action) • \(i.impact)").bold();Text(i.note)}.frame(maxWidth:.infinity,alignment:.leading)}}
 }}
 var deviceView:some View{VStack(alignment:.leading,spacing:14){
 Text("端末の保護状況").font(.largeTitle.bold())
 Text("OS標準保護を判断するための情報。ウイルス検査や自動隔離は未実装です。").foregroundStyle(.secondary)
 Button("架空の防御レイヤーを学ぶ",systemImage:"book.closed"){tab = .learn}.buttonStyle(.bordered)
 GroupBox("macOS"){Text(ProcessInfo.processInfo.operatingSystemVersionString);Text("更新の有無：未検査。システム設定のソフトウェアアップデートで確認。")}
 GroupBox("Gatekeeper"){Text(gatekeeper);Button("設定状態を確認"){
  let p=Process();p.executableURL=URL(fileURLWithPath:"/usr/sbin/spctl");p.arguments=["--status"];let pipe=Pipe();p.standardOutput=pipe;p.standardError=pipe
  do{try p.run();p.waitUntilExit();let s=String(data:pipe.fileHandleForReading.readDataToEndOfFile(),encoding:.utf8) ?? "";gatekeeper=s.contains("enabled") ? "評価が有効（状態のみ）":s.contains("disabled") ? "評価が無効（要確認）":"状態を判定できません"}catch{gatekeeper="確認できません"}
 }}
 GroupBox("XProtect"){Text(FileManager.default.fileExists(atPath:"/Library/Apple/System/Library/CoreServices/XProtect.bundle") ? "システムのXProtect関連ファイルを確認。稼働・定義の最新性・検知結果は未検査。" : "この経路でXProtectファイルを確認できません。保護の有無は未確認。")}
 GroupBox("マルウェア検知"){Text(["/opt/homebrew/bin/clamscan","/usr/local/bin/clamscan"].contains{FileManager.default.isExecutableFile(atPath:$0)} ? "ClamAV実行ファイルの存在のみ確認。署名・定義・スキャン結果は未検査。": "既定の経路にClamAVを確認できません。ウイルス未検査。");Text("隔離候補は発見の根拠を確認して本人が判断してください。自動隔離・削除・遮断は行いません。").foregroundStyle(.secondary)}
 }}
 var mailView:some View{VStack(alignment:.leading,spacing:14){
 Text("メールの怪しい兆候").font(.largeTitle.bold());Text("選択した.emlのヘッダと非符号化テキスト本文のみ。リンク・添付を開かず、外部送信しません。").foregroundStyle(.secondary)
 Button("メールファイルを選択"){let p=NSOpenPanel();p.canChooseFiles=true;p.canChooseDirectories=false;p.allowsMultipleSelection=false;p.resolvesAliases=false;if p.runModal() == .OK,let u=p.url{mail=MailReview.readFile(u)}}.buttonStyle(.borderedProminent)
 Button("架空例を確認"){mail=MailReview.inspect("From: fixture@example.test\nReply-To: fixture@other.test\nAuthentication-Results: fixture; dmarc=fail\n\nhttp://example.test")}
 if let r=mail{ForEach(r.findings,id:\.self){Label($0,systemImage:"exclamationmark.triangle").foregroundStyle(.orange)};ForEach(r.notes,id:\.self){Text($0).foregroundStyle(.secondary)}}
 }}
 var learningView:some View{VStack(alignment:.leading,spacing:12){Text("安全性を自分で判断する").font(.largeTitle.bold());LearningPanel();ForEach(lessons,id:\.0){l in GroupBox(l.0){Text(l.1).frame(maxWidth:.infinity,alignment:.leading).padding(6)}}}}
 let lessons:[(String,String)]=[("公開キーと秘密鍵","公開用キーがあっても、データへのアクセス制御は必要。管理・サービス権限やAPI秘密鍵はサーバーだけで管理。漏れた可能性があれば値を貼り付けず、失効・再発行を検討。"),("認証とRLS","ログインは本人確認。RLSは行単位の権限を制御する仕組み。別の架空利用者が他人の行を読めない・書けないことを試験する。"),("権限・ログ","最小権限で、不要な接続や外部アクセスを避ける。ログは日時・結果・根拠を記録し、秘密や個人情報を残さない。"),("試行と成功","失敗ログや怪しいURLだけでは侵入成功とは断定できない。認証結果・実際の読み書き・影響範囲を分けて確認する。"),("バックアップ","存在だけでなく復元を試験。元のファイルを無断削除せず、更新前の版と復元手順を確保。"),("静的点検の限界","検出はパターン一致による候補。誤検知・見逃しがある。CVE、マルウェア、実際の侵入やサーバー権限は別の専門的な確認が必要。")]
}
