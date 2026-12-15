import Foundation
import SideSign
import Testing
@testable import SideSignCLI

struct PortalSessionPersistenceTests {
    private let fixture = AuthSession(
        account: Account(appleID: "qa@example.invalid", identifier: "synthetic"),
        session: Session(
            dsid: "synthetic", authToken: "simulated token",
            anisetteData: AnisetteData(
                machineID: "", oneTimePassword: "", localUserID: "", routingInfo: "", deviceID: "",
                serialNumber: "", clientInfo: "", userAgent: "", clientTime: "", locale: "", timeZone: ""
            ),
            xcodeVersion: "26.0"
        )
    )

    @Test func savesAnExplicitSessionWithoutASecondDeviceDataFile() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let device = directory.appendingPathComponent("device.dat")
        let session = directory.appendingPathComponent("session.dat")
        let encryptedDeviceFixture = Data("synthetic encrypted device fixture".utf8)
        try encryptedDeviceFixture.write(to: device)

        try CommandHandler.persistPortalSession(
            fixture, at: session, deviceDataURL: device, teamDeviceDataURL: nil, password: "test-only"
        )

        #expect(try SessionManager.load(from: session, password: "test-only") == fixture)
        #expect(try Data(contentsOf: device) == encryptedDeviceFixture)
        #expect(try Set(FileManager.default.contentsOfDirectory(atPath: directory.path)) == ["session.dat", "device.dat"])
    }

    @Test func preparesRequiredDefaultDeviceDataBeforePublishingTheSession() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let device = directory.appendingPathComponent("device.dat")
        let session = directory.appendingPathComponent("session.dat")
        try Data("encrypted device fixture".utf8).write(to: device)
        let unusableTarget = device.appendingPathComponent("team.dat")

        #expect(throws: (any Error).self) {
            try CommandHandler.persistPortalSession(
                fixture, at: session, deviceDataURL: device, teamDeviceDataURL: unusableTarget, password: "test-only"
            )
        }
        #expect(!FileManager.default.fileExists(atPath: session.path))
    }
}
