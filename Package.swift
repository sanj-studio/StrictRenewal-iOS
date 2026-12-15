// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "StrictRenewal",
    platforms: [
        .iOS(.v17),
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "StrictRenewalCore",
            targets: ["StrictRenewalCore"]
        )
    ],
    dependencies: [
        .package(path: "Packages/SideSign"),
        .package(path: "Packages/Minimuxer"),
        .package(url: "https://github.com/mahee96/AnisetteKit.git", branch: "main"),
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.3.1")
    ],
    targets: [
        .target(
            name: "StrictRenewalCore",
            dependencies: [
                .product(name: "SideSign", package: "SideSign"),
                .product(name: "Minimuxer", package: "Minimuxer", condition: .when(platforms: [.iOS])),
                .product(name: "AnisetteKit", package: "AnisetteKit"),
                .product(name: "Crypto", package: "swift-crypto")
            ],
            path: "Sources/StrictRenewalCore"
        ),
        .testTarget(
            name: "StrictRenewalTests",
            dependencies: ["StrictRenewalCore"],
            path: "Tests/StrictRenewalTests"
        )
    ],
    swiftLanguageModes: [.v6]
)
