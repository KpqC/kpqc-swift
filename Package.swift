// swift-tools-version: 5.8

import PackageDescription

let package = Package(
  name: "KpqC",
  platforms: [
    .iOS(.v15),
    .macOS(.v12),
    .tvOS(.v15),
    .watchOS(.v9),
  ],
  products: [
    .library(name: "KpqC", targets: ["KpqC"])
  ],
  targets: [
    .target(
      name: "KpqC",
      path: "Sources/KpqC"
    ),
    .testTarget(
      name: "KpqCTests",
      dependencies: ["KpqC"],
      path: "Tests/KpqCTests"
    ),
  ]
)
