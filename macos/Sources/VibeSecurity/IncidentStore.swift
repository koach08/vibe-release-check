import Foundation
import Darwin
struct Incident:Identifiable,Codable,Equatable {var id=UUID();var date=Date();let observation:String;let action:String;let impact:String;let note:String}
enum IncidentStore {
 static var file:URL {FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appending(path:"Release Security Review/incidents.json")}
 static func safeLocation(_ f:URL)->Bool {
    let dir=f.deletingLastPathComponent()
    guard dir.standardizedFileURL.path==dir.resolvingSymlinksInPath().standardizedFileURL.path else{return false}
    var st=stat();let result=f.path.withCString{lstat($0,&st)}
    if result == 0 {return (st.st_mode&S_IFMT)==S_IFREG && st.st_nlink==1 && st.st_size<1_000_000}
    return errno == ENOENT
 }
 static func load()->[Incident]?{
    let f=file;guard safeLocation(f) else{return nil}
    var st=stat();if f.path.withCString({lstat($0,&st)}) != 0 {return errno == ENOENT ? [] : nil}
    guard let d=try? Data(contentsOf:f),d.count<1_000_000,let values=try? JSONDecoder().decode([Incident].self,from:d),values.count<=200 else{return nil}
    return values
 }
 static func save(_ values:[Incident])->Bool {
    do {let f=file
        guard let previous=load(),Array(values.dropLast())==previous,values.count==previous.count+1,values.count<=200,safeLocation(f) else{return false}
        try FileManager.default.createDirectory(at:f.deletingLastPathComponent(),withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        guard safeLocation(f) else{return false}
        let bytes=try JSONEncoder().encode(values);guard bytes.count<1_000_000 else{return false}
        try bytes.write(to:f,options:.atomic);try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:f.path);return true
    } catch{return false}
 }
}
