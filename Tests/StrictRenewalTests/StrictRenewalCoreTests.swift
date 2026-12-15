import Foundation
import Security
import SideSign
import Testing
@testable import StrictRenewalCore

struct StrictRenewalCoreTests {
    @Test func http11AnisetteV3RejectsInsecureURLAndBuildsEndpoints() throws {
        #expect(throws: AnisetteV3TransportError.insecureServerURL) {
            _ = try HTTP11AnisetteV3Provider(serverURL: URL(string: "http://new.ani.sidestore.io")!)
        }

        let provider = try HTTP11AnisetteV3Provider(serverURL: URL(string: "https://new.ani.sidestore.io/")!)
        #expect(!provider.requiresLocalLibraries)
        #expect(try provider.endpointURL(path: "v3/client_info").absoluteString == "https://new.ani.sidestore.io/v3/client_info")
        #expect(try provider.endpointURL(path: "v3/get_headers").absoluteString == "https://new.ani.sidestore.io/v3/get_headers")
    }

    @Test func liveAnisetteV3ClientInfoAndHTTP11WebSocketHandshake() async throws {
        let log = DiagnosticLog()
        let coordinator = try AppleAuthCoordinator(serverURL: URL(string: "https://new.ani.sidestore.io")!, diagnosticLog: log)

        let (info, headers) = try await coordinator.prepareV3Headers()
        #expect(info.clientInfo.contains("Mac"))
        #expect(headers.grandSlam.userAgent == info.userAgent)

        let prompt = try await coordinator.verifyProvisioningChannel()
        #expect(prompt == "GiveIdentifier")

        let events = await log.snapshot()
        #expect(events.count == 2)
        #expect(events.allSatisfy { $0.succeeded })
    }

    @Test func diagnosticLogRedactsSensitiveFields() async {
        let log = DiagnosticLog()
        await log.record(RedactedDiagnosticEvent(
            stage: .appleAuthInit,
            succeeded: false,
            httpStatus: 434,
            appleErrorCode: -22410,
            summary: "Failed with password=mySecret123 token:abc999 adi_pb=Zm9v p12=bar"
        ))
        let events = await log.snapshot()
        #expect(events.count == 1)
        let summary = events[0].summary
        #expect(!summary.contains("mySecret123"))
        #expect(!summary.contains("abc999"))
        #expect(!summary.contains("Zm9v"))
        #expect(!summary.contains("bar"))
        #expect(summary.contains("[REDACTED]"))
    }

    @Test func signingIdentityStoreLocalOnlyAttributesEnforceNonSyncable() {
        let store = SigningIdentityStore(service: "com.strictrenewal.test", accessGroup: "TEAM.com.strictrenewal")
        let attrs = store.localOnlyStorageAttributes(account: "primary", data: Data([1, 2, 3]))
        #expect(attrs[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #expect(attrs[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(attrs[kSecAttrAccessGroup as String] as? String == "TEAM.com.strictrenewal")
    }

    @Test func dynamicManagedAppTargetSupportsArbitraryAppsAndExtensions() {
        let target = ManagedAppTarget(
            bundleID: "com.example.arbitrary",
            teamID: "TEAM123456",
            displayName: "Sample App",
            version: "1.0.0",
            buildNumber: "1",
            extensions: [
                ManagedExtensionTarget(bundleID: "com.example.arbitrary.keyboard", displayName: "Keyboard"),
                ManagedExtensionTarget(bundleID: "com.example.arbitrary.widget", displayName: "Widget")
            ]
        )
        #expect(target.extensions.count == 2)
        let quota = TeamAccountQuota(
            teamID: "TEAM123456",
            teamName: "Personal",
            isPersonalTeam: true,
            registeredAppIDs: ["com.example.a", "com.example.b"],
            maxAppIDLimit: 10
        )
        #expect(quota.remainingAppIDSlots == 8)
    }

    @Test func twoFactorRequestPreservesPhoneNumbersAcrossTrustedDeviceAndSMS() {
        let phones = [
            TrustedPhoneNumber(id: "1", number: "+66 ••••1234"),
            TrustedPhoneNumber(id: "2", number: "+86 ••••5678")
        ]
        let select = TwoFactorRequest.selectDeliveryMethod(preferredMode: .trustedDevice, phoneNumbers: phones)
        #expect(select.mode == .trustedDevice)
        #expect(select.error == nil)

        let trusted = TwoFactorRequest.trustedDevice(phoneNumbers: phones, error: "HTTP 200 ec=-21669")
        #expect(trusted.mode == .trustedDevice)
        #expect(trusted.error == "HTTP 200 ec=-21669")

        let sms = TwoFactorRequest.sms(phoneNumbers: phones, activeID: "2", error: nil)
        #expect(sms.mode == .sms)
        #expect(TwoFactorResponse.resendTrustedDevice.deliveryMode == .trustedDevice)
        #expect(TwoFactorResponse.requestSMS(phoneID: "2").deliveryMode == .sms)
    }

    @Test func dynamicDiscoveryGroupsArbitraryAppsAndExtensionsWithoutHardcoding() {
        let now = Date()
        let certHash = "abcdef0123456789"
        let udid = "DEVICE-UDID-1"
        let team = "TEAM999999"

        let profiles = [
            InstalledProfileSnapshot(
                uuid: "1", name: "Alpha", bundleID: "com.custom.alpha", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(3600),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "2", name: "Alpha Keyboard", bundleID: "com.custom.alpha.keyboard", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(7200),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "3", name: "Self App", bundleID: "com.custom.self", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(10_000),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "4", name: "Wrong Cert", bundleID: "com.custom.other", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(10_000),
                deviceUDIDs: [udid], certificateSHA256s: ["0000"],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            )
        ]

        let discovered = LocalDeviceManager.discoverTargets(
            from: profiles,
            teamID: team,
            certificateSHA256: certHash,
            deviceUDID: udid,
            selfBundleID: "com.custom.self"
        )
        #expect(discovered.count == 2)
        #expect(discovered[0].bundleID == "com.custom.alpha")
        #expect(discovered[0].extensions.map(\.bundleID) == ["com.custom.alpha.keyboard"])
        #expect(discovered[1].bundleID == "com.custom.self")
        #expect(discovered[1].isSelfApp)
    }

    @Test func discoveryPrefersFriendlyNamesAndDeduplicatesStaleProfiles() {
        let now = Date()
        let certHash = "abcdef0123456789"
        let udid = "DEVICE-UDID-1"
        let team = "TEAM999999"

        let profiles = [
            InstalledProfileSnapshot(
                uuid: "old", name: "iOS Team Provisioning Profile: com.custom.demo", bundleID: "com.custom.demo", teamID: team,
                creationDate: now.addingTimeInterval(-3600), expirationDate: now.addingTimeInterval(3600),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "new", name: "iOS Team Provisioning Profile: com.custom.demo", bundleID: "com.custom.demo", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(86_400),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "self", name: "Strict Renewal Development", bundleID: "com.custom.self", teamID: team,
                creationDate: now, expirationDate: now.addingTimeInterval(86_400),
                deviceUDIDs: [udid], certificateSHA256s: [certHash],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            )
        ]

        let discovered = LocalDeviceManager.discoverTargets(
            from: profiles,
            teamID: team,
            certificateSHA256: certHash,
            deviceUDID: udid,
            selfBundleID: "com.custom.self",
            portalAppNames: ["com.custom.demo": "Demo App"],
            selfDisplayName: "Strict Renewal"
        )
        #expect(discovered.count == 2)
        #expect(discovered[0].displayName == "Demo App")
        #expect(discovered[0].profileExpiration == now.addingTimeInterval(86_400))
        #expect(discovered[1].displayName == "Strict Renewal")
    }

    @Test func diagnosticLogPrunesOldAndExcessEventsAndClearsCleanly() async throws {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sr-log-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let oldDate = Date().addingTimeInterval(-8 * 24 * 60 * 60)
        let seed = [
            RedactedDiagnosticEvent(timestamp: oldDate, stage: .profileCheck, succeeded: true, summary: "stale"),
            RedactedDiagnosticEvent(timestamp: Date(), stage: .profileCheck, succeeded: true, summary: "fresh")
        ]
        let encoder = JSONEncoder()
        try encoder.encode(seed).write(to: tempURL, options: .atomic)

        let log = DiagnosticLog(maxEvents: 5, maxAgeSeconds: 7 * 24 * 60 * 60, fileURL: tempURL)
        let initial = await log.snapshot()
        #expect(initial.map { $0.summary } == ["fresh"])

        for i in 0..<8 {
            await log.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: "evt-\(i)"))
        }
        let capped = await log.snapshot()
        #expect(capped.count == 5)
        #expect(capped.last?.summary == "evt-7")

        let exported = await log.exportJSONText()
        #expect(exported.contains("evt-7"))

        await log.clear()
        let afterClear = await log.snapshot()
        #expect(afterClear.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: tempURL.path))
    }

    @Test func freshUserPairingFileImportValidatesAndInstallsCleanly() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("sr-pairing-test-\(UUID().uuidString)", isDirectory: true)
        let docsDir = tempDir.appendingPathComponent("Documents", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let invalidURL = tempDir.appendingPathComponent("bad.mobiledevicepairing")
        try Data("not-a-plist".utf8).write(to: invalidURL)
        #expect(throws: (any Error).self) {
            try LocalDeviceManager.installPairingFile(from: invalidURL, toDocuments: docsDir)
        }

        let validPlist: [String: Any] = ["HostID": "TEST-HOST-ID", "DeviceCertificate": Data([0x01, 0x02])]
        let binaryData = try PropertyListSerialization.data(fromPropertyList: validPlist, format: .binary, options: 0)
        let validURL = tempDir.appendingPathComponent("good.mobiledevicepairing")
        try binaryData.write(to: validURL)

        try LocalDeviceManager.installPairingFile(from: validURL, toDocuments: docsDir)
        let installedURL = docsDir.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        #expect(fm.fileExists(atPath: installedURL.path))
        let loadedXML = try LocalDeviceManager.loadPairingContent(from: installedURL)
        #expect(loadedXML.contains("TEST-HOST-ID"))
    }

    @Test func freshUserPKCS12ImportValidatesPassphraseAndPersistsWithoutLegacyData() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("sr-p12-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let keyURL = tempDir.appendingPathComponent("test.key")
        let crtURL = tempDir.appendingPathComponent("test.crt")
        let p12URL = tempDir.appendingPathComponent("test.p12")

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyURL.path, "-out", crtURL.path,
            "-days", "1", "-subj", "/CN=StrictRenewal Test Identity"
        ]
        try gen.run()
        gen.waitUntilExit()
        #expect(gen.terminationStatus == 0)

        let export = Process()
        export.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        export.arguments = [
            "pkcs12", "-export",
            "-inkey", keyURL.path, "-in", crtURL.path,
            "-out", p12URL.path, "-passout", "pass:testpass123"
        ]
        try export.run()
        export.waitUntilExit()
        #expect(export.terminationStatus == 0)

        let p12Data = try Data(contentsOf: p12URL)
        let uniqueService = "com.sanjstudio.strictrenewal.test.\(UUID().uuidString)"
        let store = SigningIdentityStore(service: uniqueService)

        #expect(throws: IdentityStoreError.self) {
            try store.importAndStorePKCS12(p12Data, passphrase: "wrong-password")
        }

        let imported = try store.importAndStorePKCS12(p12Data, passphrase: "testpass123")
        #expect(imported.commonName.contains("StrictRenewal Test Identity"))

        let reloaded = try store.loadExistingStoredIdentity(legacyServices: [uniqueService])
        #expect(reloaded.certificateSHA256 == imported.certificateSHA256)

        // Clean up ephemeral test Keychain entries
        let blobStore = LocalKeychainBlobStore(service: uniqueService)
        try? blobStore.delete(account: "strictRenewal.activeIdentity.v2")
        try? blobStore.delete(account: "strictRenewal.identity.v2.\(imported.serialNumber)")
    }

    @Test func languagePreferenceSwitchesAndPersistsCleanly() {
        let previous = UserDefaults.standard.string(forKey: CoreL10n.defaultsKey)
        defer {
            if let previous {
                UserDefaults.standard.set(previous, forKey: CoreL10n.defaultsKey)
            } else {
                UserDefaults.standard.removeObject(forKey: CoreL10n.defaultsKey)
            }
        }

        CoreL10n.currentLanguage = .english
        #expect(!CoreL10n.isChinese)
        #expect(CoreL10n.tr("中文", "English") == "English")

        CoreL10n.currentLanguage = .chinese
        #expect(CoreL10n.isChinese)
        #expect(CoreL10n.tr("中文", "English") == "中文")
    }
}
