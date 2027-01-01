// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "VibeSecurity", platforms: [.macOS(.v14)], products: [.executable(name:"VibeSecurity",targets:["VibeSecurity"])], targets:[.target(name:"ReviewCore"),.executableTarget(name:"VibeSecurity",dependencies:["ReviewCore"]),.testTarget(name:"ReviewCoreTests",dependencies:["ReviewCore"])])
