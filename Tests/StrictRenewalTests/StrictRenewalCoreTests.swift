import Darwin
import Foundation
import Security
import SideSign
import Testing
@testable import StrictRenewalCore

@Suite(.serialized)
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
            installedApps: [InstalledApplication(bundleID: "com.custom.alpha", extensions: ["com.custom.alpha.keyboard"]), InstalledApplication(bundleID: "com.custom.self", displayName: "Strict Renewal")],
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
            installedApps: [InstalledApplication(bundleID: "com.custom.demo", displayName: "Demo App"), InstalledApplication(bundleID: "com.custom.self", displayName: "Strict Renewal")],
            teamID: team,
            certificateSHA256: certHash,
            deviceUDID: udid,
            selfBundleID: "com.custom.self"
        )
        #expect(discovered.count == 2)
        #expect(discovered[0].displayName == "Demo App")
        #expect(discovered[0].profileExpiration == now.addingTimeInterval(86_400))
        #expect(discovered[1].displayName == "Strict Renewal")
    }

    @Test func profileOnlyAppsAndUninstalledExtensionsAreExcluded() throws {
        let now = Date()
        let ids = ["example.host", "example.host.keyboard", "example.host.stale", "example.host.other", "example.orphan"]
        let profiles = ids.map { id in
            InstalledProfileSnapshot(
                uuid: id, name: "App", bundleID: id, teamID: "TEAM",
                creationDate: now, expirationDate: now.addingTimeInterval(3600),
                deviceUDIDs: ["DEVICE"], certificateSHA256s: ["cert"],
                keychainAccessGroups: [], applicationGroups: [], rawData: Data()
            )
        }
        let catalog = [
            InstalledApplication(bundleID: "example.host", extensions: ["example.host.keyboard"]),
            InstalledApplication(bundleID: "example.host.other")
        ]
        let apps = LocalDeviceManager.discoverTargets(
            from: profiles, installedApps: catalog, teamID: "TEAM",
            certificateSHA256: "cert", deviceUDID: "DEVICE", selfBundleID: nil
        )
        #expect(apps.map(\.bundleID) == ["example.host", "example.host.other"])
        #expect(apps[0].displayName == "example.host")
        #expect(apps[0].extensions.map(\.bundleID) == ["example.host.keyboard"])
        #expect(apps[1].extensions.isEmpty)
        #expect(LocalDeviceManager.discoverTargets(
            from: profiles, installedApps: [], teamID: "TEAM",
            certificateSHA256: "cert", deviceUDID: "DEVICE", selfBundleID: nil
        ).isEmpty)
    }

    @Test func installationProxyMetadataDistinguishesPluginsAndPlaceholders() throws {
        let records: [[String: Any]] = [
            ["CFBundleIdentifier": "example.host", "CFBundleDisplayName": "Host",
             "Path": "/Applications/Host.app", "PlugInKitPlugins": [
                "example.host.keyboard": ["CFBundleIdentifier": "example.host.keyboard"]
             ]],
            ["CFBundleIdentifier": "example.host.separate", "Path": "/Applications/Separate.app"],
            ["CFBundleIdentifier": "example.host.placeholder", "IsPlaceholder": true],
            ["CFBundleIdentifier": "example.host.orphan", "CFBundlePackageType": "XPC!",
             "Path": "/Applications/Missing.app/PlugIns/Orphan.appex"]
        ]
        let encoded = try records.map { try PropertyListSerialization.data(fromPropertyList: $0, format: .binary, options: 0) }
        let apps = try LocalDeviceManager.parseInstalledApplications(encoded)
        #expect(apps.map(\.bundleID).sorted() == ["example.host", "example.host.separate"])
        #expect(apps.first(where: { $0.bundleID == "example.host" })?.extensions == ["example.host.keyboard"])
        #expect(throws: LocalDeviceError.self) {
            try LocalDeviceManager.parseInstalledApplications([Data("invalid".utf8)])
        }
    }

    @Test func nestedProfileRequiresPositiveContainerProbe() async throws {
        let mains = [InstalledApplication(bundleID: "example.host"), InstalledApplication(bundleID: "example.host.other")]
        let ids: Set<String> = ["example.host.keyboard", "example.host.stale", "example.orphan", "example.host.other.widget"]
        let confirmed = try await LocalDeviceManager.confirmNestedExtensions(in: mains, profileBundleIDs: ids) { id in
            id == "example.host.keyboard" || id == "example.host.other.widget"
        }
        #expect(confirmed[0].extensions == ["example.host.keyboard"])
        #expect(confirmed[1].extensions == ["example.host.other.widget"])
        await #expect(throws: LocalDeviceError.self) {
            try await LocalDeviceManager.confirmNestedExtensions(in: mains, profileBundleIDs: ids) { _ in
                throw LocalDeviceError.inventoryUnavailable
            }
        }
    }

    @Test func staleInventoryCannotAuthorizeRenewalAfterNetworkSwitch() {
        var verification = InventoryVerification()
        verification.invalidate()
        let wifi = verification.generation
        let wifiConfirmed = verification.confirm(generation: wifi)
        #expect(wifiConfirmed)
        #expect(verification.isVerified)
        verification.invalidate()
        let cellular = verification.generation
        #expect(!verification.isVerified)
        let staleConfirmed = verification.confirm(generation: wifi)
        #expect(!staleConfirmed)
        #expect(!verification.isVerified)
        let cellularConfirmed = verification.confirm(generation: cellular)
        #expect(cellularConfirmed)
        #expect(verification.isVerified)
        verification.invalidate()
        #expect(!verification.isVerified)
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

        let validPlist: [String: Any] = [
            "WiFiMACAddress": "aa:bb:cc:dd:ee:ff",
            "SystemBUID": "TEST-SYSTEM-BUID",
            "RootPrivateKey": Data([0x01, 0x02, 0x03]),
            "HostPrivateKey": Data([0x04, 0x05, 0x06]),
            "HostID": "TEST-HOST-ID",
            "RootCertificate": Data([0x07, 0x08, 0x09]),
            "UDID": "00008130-0011223344556677",
            "EscrowBag": Data([0x0A, 0x0B]),
            "HostCertificate": Data([0x0C, 0x0D]),
            "DeviceCertificate": Data([0x0E, 0x0F])
        ]
        let binaryData = try PropertyListSerialization.data(fromPropertyList: validPlist, format: .binary, options: 0)
        let validURL = tempDir.appendingPathComponent("good.mobiledevicepairing")
        try binaryData.write(to: validURL)

        let installed = try LocalDeviceManager.installPairingFile(from: validURL, toDocuments: docsDir)
        #expect(installed.protocolKind == .lockdown)
        #expect(installed.identifier == "00008130-0011223344556677")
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
        let uniqueService = "com.sanj.strictrenewal.test.\(UUID().uuidString)"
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

    @Test func wireGuardLoopbackConfigTargetsOnlyLoopbackPeerAndExportsCleanly() throws {
        #expect(WireGuardLoopbackConfig.content.contains("AllowedIPs = 10.7.0.1/32"))
        #expect(!WireGuardLoopbackConfig.content.contains("0.0.0.0/0"))
        #expect(WireGuardLoopbackConfig.content.contains("Endpoint = 127.0.0.1:51820"))

        let exportedURL = try #require(WireGuardLoopbackConfig.exportTemporaryFileURL())
        defer { try? FileManager.default.removeItem(at: exportedURL) }
        #expect(exportedURL.lastPathComponent == "StrictRenewal-Loopback.conf")
        let readBack = try String(contentsOf: exportedURL, encoding: .utf8)
        #expect(readBack == WireGuardLoopbackConfig.content)
    }

    @Test func localDeviceManagerAcceptsDiagnosticLogAndPreservesRedactedProbeSummary() async {
        let log = DiagnosticLog()
        _ = LocalDeviceManager(diagnosticLog: log)
        let probeLine = "Local VPN probe (final): path=satisfied(cellular) port=62078 timeout=1000ms utun=[utun0(v4=none,v6=1),utun4(v4=10.7.0.10,v6=1)] candidates=[10.7.0.1] probes=[10.7.0.1:62078->errno=61(Connection refused,4ms)] selected=nil"
        await log.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: false, summary: probeLine))
        let events = await log.snapshot()
        #expect(events.count == 1)
        #expect(events[0].summary == probeLine)
    }

    @Test func pairingFileValidatorAcceptsRemotePairingXMLBinaryAndJSON() throws {
        let privBytes = Data([0x10, 0x20, 0x30, 0x40, 0x50])
        let pubBytes = Data([0xA1, 0xB2, 0xC3, 0xD4, 0xE5])
        let altIrkBytes = Data(repeating: 0x7F, count: 16)
        let identifier = "12345678-ABCD-1234-ABCD-1234567890AB"

        let rpDict: [String: Any] = [
            "identifier": identifier,
            "private_key": privBytes,
            "public_key": pubBytes,
            "alt_irk": altIrkBytes,
            "hostname": "StrictRenewalHost"
        ]

        // 1. XML Plist
        let xmlData = try PropertyListSerialization.data(fromPropertyList: rpDict, format: .xml, options: 0)
        let xmlResult = try PairingFileValidator.validate(data: xmlData)
        #expect(xmlResult.protocolKind == .rppairing)
        #expect(xmlResult.identifier == identifier)
        #expect(xmlResult.identifierPrefix == "12345678…")
        #expect(!xmlResult.convertedFromJSON)
        #expect(xmlResult.contentSHA256.count == 64)

        // 2. Binary Plist -> normalized to canonical XML Plist
        let binData = try PropertyListSerialization.data(fromPropertyList: rpDict, format: .binary, options: 0)
        let binResult = try PairingFileValidator.validate(data: binData)
        #expect(binResult.protocolKind == .rppairing)
        #expect(!binResult.convertedFromJSON)
        #expect(binResult.canonicalXMLContent.hasPrefix("<?xml"))
        #expect(binResult.contentSHA256 == xmlResult.contentSHA256)

        // 3. JSON with Base64 strings and null field -> converted to canonical XML Plist with <data> entries
        let jsonBase64: [String: Any] = [
            "identifier": identifier,
            "private_key": privBytes.base64EncodedString(),
            "public_key": pubBytes.base64EncodedString(),
            "alt_irk": altIrkBytes.base64EncodedString(),
            "hostname": "StrictRenewalHost",
            "optional_null": NSNull()
        ]
        let jsonBase64Data = try JSONSerialization.data(withJSONObject: jsonBase64, options: [])
        let jsonBase64Result = try PairingFileValidator.validate(data: jsonBase64Data)
        #expect(jsonBase64Result.protocolKind == .rppairing)
        #expect(jsonBase64Result.convertedFromJSON)
        #expect(jsonBase64Result.canonicalXMLContent.contains("<data>"))
        let reparsedBase64 = try #require(
            try PropertyListSerialization.propertyList(
                from: Data(jsonBase64Result.canonicalXMLContent.utf8),
                options: [],
                format: nil
            ) as? [String: Any]
        )
        #expect(reparsedBase64["private_key"] as? Data == privBytes)
        #expect(reparsedBase64["public_key"] as? Data == pubBytes)
        #expect(reparsedBase64["alt_irk"] as? Data == altIrkBytes)
        #expect(reparsedBase64["optional_null"] == nil)

        // 4. JSON with byte arrays -> converted to canonical XML Plist
        let jsonByteArray: [String: Any] = [
            "identifier": identifier,
            "private_key": privBytes.map { Int($0) },
            "public_key": pubBytes.map { Int($0) }
        ]
        let jsonByteData = try JSONSerialization.data(withJSONObject: jsonByteArray, options: [])
        let jsonByteResult = try PairingFileValidator.validate(data: jsonByteData)
        #expect(jsonByteResult.protocolKind == .rppairing)
        #expect(jsonByteResult.convertedFromJSON)
        let reparsedBytes = try #require(
            try PropertyListSerialization.propertyList(
                from: Data(jsonByteResult.canonicalXMLContent.utf8),
                options: [],
                format: nil
            ) as? [String: Any]
        )
        #expect(reparsedBytes["private_key"] as? Data == privBytes)
        #expect(reparsedBytes["public_key"] as? Data == pubBytes)
    }

    @Test func pairingFileValidatorAcceptsLockdownAndRejectsMissingKeysOrCorruptedData() throws {
        let validLockdown: [String: Any] = [
            "WiFiMACAddress": "11:22:33:44:55:66",
            "SystemBUID": "BUID-1234",
            "RootPrivateKey": Data([0x01, 0x02]),
            "HostPrivateKey": Data([0x03, 0x04]),
            "HostID": "HOST-1234",
            "RootCertificate": Data([0x05, 0x06]),
            "UDID": "00008130-AABBCCDDEEFF0011",
            "EscrowBag": Data([0x07, 0x08]),
            "HostCertificate": Data([0x09, 0x0A]),
            "DeviceCertificate": Data([0x0B, 0x0C])
        ]
        let lockdownXML = try PropertyListSerialization.data(fromPropertyList: validLockdown, format: .xml, options: 0)
        let validated = try PairingFileValidator.validate(data: lockdownXML)
        #expect(validated.protocolKind == .lockdown)
        #expect(validated.identifier == "00008130-AABBCCDDEEFF0011")
        #expect(validated.identifierPrefix == "00008130…")
        #expect(!validated.convertedFromJSON)

        // Missing one required lockdown key (EscrowBag)
        var missingLockdown = validLockdown
        missingLockdown.removeValue(forKey: "EscrowBag")
        let missingLockdownData = try PropertyListSerialization.data(fromPropertyList: missingLockdown, format: .xml, options: 0)
        #expect(throws: PairingFileValidationError.incompletePairingFile(protocolKind: .lockdown, missingKeys: ["EscrowBag"])) {
            try PairingFileValidator.validate(data: missingLockdownData)
        }

        // Missing one required rppairing key (public_key)
        let missingRPData = try PropertyListSerialization.data(
            fromPropertyList: ["identifier": "ID-1", "private_key": Data([0x01])],
            format: .xml,
            options: 0
        )
        #expect(throws: PairingFileValidationError.incompletePairingFile(protocolKind: .rppairing, missingKeys: ["public_key"])) {
            try PairingFileValidator.validate(data: missingRPData)
        }

        // Invalid Base64 in JSON rppairing
        let badBase64JSON = Data(#"{"identifier":"ID-1","private_key":"not-valid-base64!!!","public_key":"AQID"}"#.utf8)
        #expect(throws: PairingFileValidationError.self) {
            try PairingFileValidator.validate(data: badBase64JSON)
        }

        // Corrupted / empty / unrecognized payloads
        #expect(throws: PairingFileValidationError.unreadableData) {
            try PairingFileValidator.validate(data: Data())
        }
        #expect(throws: PairingFileValidationError.self) {
            try PairingFileValidator.validate(data: Data("corrupted random bytes $$$".utf8))
        }
        let unrelatedPlist = try PropertyListSerialization.data(fromPropertyList: ["foo": "bar"], format: .xml, options: 0)
        #expect(throws: PairingFileValidationError.self) {
            try PairingFileValidator.validate(data: unrelatedPlist)
        }
    }

    @Test func remotePairingPortDiscoveryEnforcesThreeTierFallbackAndPersistence() async throws {
        // Pure 3-tier order: [manual override] -> [Bonjour live] -> [last cached, 49152]
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                manualOverridePort: 55555,
                bonjourDiscoveredPort: 51234,
                lastDiscoveredPort: 50000
            ) == [55555, 51234, 50000, 49152]
        )
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                manualOverridePort: nil,
                bonjourDiscoveredPort: 51234,
                lastDiscoveredPort: 50000
            ) == [51234, 50000, 49152]
        )
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                manualOverridePort: nil,
                bonjourDiscoveredPort: nil,
                lastDiscoveredPort: 50000
            ) == [50000, 49152]
        )
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                manualOverridePort: nil,
                bonjourDiscoveredPort: nil,
                lastDiscoveredPort: nil
            ) == [49152]
        )
        // Deduplication and port 0 filtering
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                manualOverridePort: 49152,
                bonjourDiscoveredPort: 49152,
                lastDiscoveredPort: 0
            ) == [49152]
        )
        // Default mode ignores manual/bonjour/cached and returns fixed 49152
        #expect(
            RemotePairingPortDiscovery.buildCandidatePorts(
                mode: .defaultPort,
                manualOverridePort: 55555,
                bonjourDiscoveredPort: 51234,
                lastDiscoveredPort: 50000
            ) == [49152]
        )

        // Isolated UserDefaults suite to verify persistence and mock Bonjour probe fallback
        let suiteName = "strictRenewal.test.rpPort.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let discovery1 = RemotePairingPortDiscovery(
            userDefaults: defaults,
            timeoutSeconds: 0.2,
            bonjourProbe: { _, _ in 52345 }
        )
        let firstResolution = await discovery1.resolveCandidates(preferredIdentifier: "12345678-ABCD")
        #expect(firstResolution.bonjourPort == 52345)
        #expect(firstResolution.candidates == [52345, 49152])
        #expect(discovery1.lastDiscoveredPort == 52345)

        // New instance reads persisted lastDiscoveredPort when Bonjour finds nothing
        let discovery2 = RemotePairingPortDiscovery(
            userDefaults: defaults,
            timeoutSeconds: 0.2,
            bonjourProbe: { _, _ in nil }
        )
        #expect(discovery2.lastDiscoveredPort == 52345)
        let fallbackResolution = await discovery2.resolveCandidates()
        #expect(fallbackResolution.bonjourPort == nil)
        #expect(fallbackResolution.cachedPort == 52345)
        #expect(fallbackResolution.candidates == [52345, 49152])

        // Manual override takes Tier 1 ahead of Bonjour & cached
        discovery2.portMode = .manualOverride
        discovery2.manualOverridePort = 54321
        let manualResolution = await discovery2.resolveCandidates()
        #expect(manualResolution.candidates == [54321, 52345, 49152])

        // Real NWBrowser path terminates cleanly within short timeout
        let livePort = await RemotePairingPortDiscovery.browseBonjourPort(timeoutSeconds: 0.3)
        #expect(livePort == nil || (livePort ?? 0) > 0)
    }

    @Test func installPairingFileSupportsJSONRemotePairingAndHotReplacementSHA256Change() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("sr-rp-install-\(UUID().uuidString)", isDirectory: true)
        let docsDir = tempDir.appendingPathComponent("Documents", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let rp1JSON = Data(#"{"identifier":"AAAAAAAA-1111-2222-3333-444444444444","private_key":"AQIDBA==","public_key":"BQYHCA=="}"#.utf8)
        let rp1URL = tempDir.appendingPathComponent("first.json")
        try rp1JSON.write(to: rp1URL)

        let installed1 = try LocalDeviceManager.installPairingFile(from: rp1URL, toDocuments: docsDir)
        #expect(installed1.protocolKind == .rppairing)
        #expect(installed1.convertedFromJSON)

        let storedURL = docsDir.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        let reloaded1 = try LocalDeviceManager.loadValidatedPairingFile(from: storedURL)
        #expect(reloaded1.protocolKind == .rppairing)
        #expect(!reloaded1.convertedFromJSON) // Stored as canonical XML Plist
        #expect(reloaded1.contentSHA256 == installed1.contentSHA256)

        // Replace with a second .rppairing file and confirm SHA-256 changes for hot-reload detection
        let rp2JSON = Data(#"{"identifier":"BBBBBBBB-1111-2222-3333-444444444444","private_key":"CQok","public_key":"CwwN"}"#.utf8)
        let rp2URL = tempDir.appendingPathComponent("second.rppairing")
        try rp2JSON.write(to: rp2URL)

        let installed2 = try LocalDeviceManager.installPairingFile(from: rp2URL, toDocuments: docsDir)
        #expect(installed2.contentSHA256 != installed1.contentSHA256)
        let reloaded2 = try LocalDeviceManager.loadValidatedPairingFile(from: storedURL)
        #expect(reloaded2.identifier == "BBBBBBBB-1111-2222-3333-444444444444")
        #expect(reloaded2.contentSHA256 == installed2.contentSHA256)
    }

    @Test func connectionDiagnosticFormatsProtocolPortAndBonjourPortCleanly() async {
        let rpLine = LocalDeviceManager.formatConnectionDiagnostic(
            protocolKind: .rppairing,
            port: 52345,
            bonjourPort: 52345,
            candidates: [52345, 49152],
            detail: "id=12345678…"
        )
        #expect(rpLine.contains("protocol=rppairing"))
        #expect(rpLine.contains("port=52345"))
        #expect(rpLine.contains("bonjourPort=52345"))
        #expect(rpLine.contains("candidates=[52345,49152]"))

        let lockdownLine = LocalDeviceManager.formatConnectionDiagnostic(
            protocolKind: .lockdown,
            port: 62078,
            bonjourPort: nil
        )
        #expect(lockdownLine == "protocol=lockdown port=62078 bonjourPort=none")

        let log = DiagnosticLog()
        await log.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: rpLine))
        let events = await log.snapshot()
        #expect(events.first?.summary == rpLine)
    }

    @Test func cellularOnlyEconnrefusedMapsToFriendlyLocalizedPromptWhilePreservingOtherDiagnostics() {
        let previousLang = UserDefaults.standard.string(forKey: CoreL10n.defaultsKey)
        defer {
            if let previousLang {
                UserDefaults.standard.set(previousLang, forKey: CoreL10n.defaultsKey)
            } else {
                UserDefaults.standard.removeObject(forKey: CoreL10n.defaultsKey)
            }
        }

        let rawNoDevice = "NoDevice: VPN tunnel iface is up but tunnel peer IP is not yet reachable — VPN may not be routing device traffic correctly. Cause: DeviceEndpointNotInitialized"
        let cellularRefused = LocalVPNProbeSnapshot(
            usesCellular: true,
            usesWifi: false,
            hasIPv4UTun: true,
            probeErrnoCodes: [ECONNREFUSED]
        )
        #expect(cellularRefused.isCellularLocalServiceRefused)

        let mappedNoDevice = LocalDeviceManager.mapConnectionError(
            kind: .noDevice,
            rawDescription: rawNoDevice,
            probe: cellularRefused
        )
        #expect(mappedNoDevice == .cellularLocalServiceUnavailable)

        let mappedNotReachable = LocalDeviceManager.mapConnectionError(
            kind: .notReachable,
            rawDescription: "NotReachable: TCP port poll failed",
            probe: LocalVPNProbeSnapshot(
                usesCellular: true,
                usesWifi: false,
                hasIPv4UTun: true,
                probeErrnoCodes: [ETIMEDOUT, ECONNREFUSED]
            )
        )
        #expect(mappedNotReachable == .cellularLocalServiceUnavailable)

        CoreL10n.currentLanguage = .chinese
        let zhMessage = mappedNoDevice.localizedDescription
        #expect(zhMessage == "纯蜂窝网络下 iOS 未开启本地设备服务，请连接任意 Wi-Fi（或个人热点）后重试")
        #expect(!zhMessage.contains("NoDevice"))
        #expect(!zhMessage.contains("DeviceEndpointNotInitialized"))

        CoreL10n.currentLanguage = .english
        let enMessage = mappedNoDevice.localizedDescription
        #expect(enMessage.contains("Wi-Fi"))
        #expect(!enMessage.contains("DeviceEndpointNotInitialized"))

        // True timeout on cellular must keep original endpoint diagnostic.
        let cellularTimeout = LocalVPNProbeSnapshot(
            usesCellular: true,
            usesWifi: false,
            hasIPv4UTun: true,
            probeErrnoCodes: [ETIMEDOUT]
        )
        #expect(!cellularTimeout.isCellularLocalServiceRefused)
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noDevice, rawDescription: rawNoDevice, probe: cellularTimeout)
                == .endpointUnavailable(rawNoDevice)
        )

        // Wi-Fi or wired active with ECONNREFUSED must keep original endpoint diagnostic.
        let wifiRefused = LocalVPNProbeSnapshot(
            usesCellular: false,
            usesWifi: true,
            hasIPv4UTun: true,
            probeErrnoCodes: [ECONNREFUSED]
        )
        let wifiAndCellularRefused = LocalVPNProbeSnapshot(
            usesCellular: true,
            usesWifi: true,
            hasIPv4UTun: true,
            probeErrnoCodes: [ECONNREFUSED]
        )
        let wiredRefused = LocalVPNProbeSnapshot(
            usesCellular: true,
            usesWifi: false,
            usesWired: true,
            hasIPv4UTun: true,
            probeErrnoCodes: [ECONNREFUSED]
        )
        #expect(!wifiRefused.isCellularLocalServiceRefused)
        #expect(!wifiAndCellularRefused.isCellularLocalServiceRefused)
        #expect(!wiredRefused.isCellularLocalServiceRefused)
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noDevice, rawDescription: rawNoDevice, probe: wifiRefused)
                == .endpointUnavailable(rawNoDevice)
        )
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noDevice, rawDescription: rawNoDevice, probe: wifiAndCellularRefused)
                == .endpointUnavailable(rawNoDevice)
        )
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noDevice, rawDescription: rawNoDevice, probe: wiredRefused)
                == .endpointUnavailable(rawNoDevice)
        )

        // Missing IPv4 utun must not trigger the cellular-with-utun prompt.
        let noIPv4UTun = LocalVPNProbeSnapshot(
            usesCellular: true,
            usesWifi: false,
            hasIPv4UTun: false,
            probeErrnoCodes: [ECONNREFUSED]
        )
        #expect(!noIPv4UTun.isCellularLocalServiceRefused)
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noDevice, rawDescription: rawNoDevice, probe: noIPv4UTun)
                == .endpointUnavailable(rawNoDevice)
        )

        // VPN disconnected, invalid VPN, no connection, and invalid pairing stay untouched.
        let rawNoVPN = "NoVPN: No IPv4 utun interface detected"
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noVPN, rawDescription: rawNoVPN, probe: cellularRefused)
                == .vpnDisconnected(rawNoVPN)
        )
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .invalidVPN, rawDescription: "InvalidVPN", probe: cellularRefused)
                == .endpointUnavailable("InvalidVPN")
        )
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .noConnection, rawDescription: "NoConnection", probe: cellularRefused)
                == .networkUnavailable("NoConnection")
        )
        #expect(
            LocalDeviceManager.mapConnectionError(kind: .invalidPairing, rawDescription: "InvalidPairing", probe: cellularRefused)
                == .pairingInvalid("InvalidPairing")
        )
    }

    @Test func udidNormalizationMatchesAcrossHyphensCaseWhitespaceAndDiscovery() {
        #expect(LocalDeviceManager.normalizeUDID(" 00008140-001122334455667a \n") == "00008140001122334455667A")
        #expect(LocalDeviceManager.udidsMatch("00008140-001122334455667A", "00008140001122334455667a"))
        #expect(LocalDeviceManager.udidsMatch("  00008140-001122334455667a ", "00008140-001122334455667A"))
        #expect(!LocalDeviceManager.udidsMatch("00008140-001122334455667A", "00008140-001122334455667B"))
        #expect(!LocalDeviceManager.udidsMatch("", ""))
        #expect(!LocalDeviceManager.udidsMatch("   ---  ", ""))
        #expect(LocalDeviceManager.containsNormalizedUDID(["00008140001122334455667a"], matching: "00008140-001122334455667A"))
        #expect(!LocalDeviceManager.containsNormalizedUDID(["00008140001122334455667a"], matching: "   "))

        let feature = LocalDeviceManager.redactedUDIDFeature("00008140-001122334455667A")
        #expect(feature.hasPrefix("00008140…"))
        #expect(feature.contains("len=25"))
        #expect(feature.contains("hyphen=true"))
        #expect(feature.contains("case=upper"))
        #expect(!feature.contains("4455667A"))

        let now = Date()
        let certHash = "abcdef0123456789"
        let team = "TEAM999999"
        let profile = InstalledProfileSnapshot(
            uuid: "norm-1",
            name: "Normalized App",
            bundleID: "com.custom.norm",
            teamID: team,
            creationDate: now,
            expirationDate: now.addingTimeInterval(3600),
            deviceUDIDs: ["00008140001122334455667a"],
            certificateSHA256s: [certHash],
            keychainAccessGroups: [],
            applicationGroups: [],
            rawData: Data()
        )
        let matchingIDs = LocalDeviceManager.matchingProfileIDs(
            [profile],
            teamID: team,
            certificateSHA256: certHash.uppercased(),
            deviceUDID: " 00008140-001122334455667A "
        )
        #expect(matchingIDs == ["com.custom.norm"])

        let targets = LocalDeviceManager.discoverTargets(
            from: [profile],
            installedApps: [InstalledApplication(bundleID: "com.custom.norm", displayName: "Norm App")],
            teamID: team,
            certificateSHA256: certHash,
            deviceUDID: "00008140-001122334455667A",
            selfBundleID: nil
        )
        #expect(targets.map(\.bundleID) == ["com.custom.norm"])
    }

    @Test func appleAuthCoordinatorSelectsTargetTeamAndAlignsXcodeVersion() throws {
        #expect(AppleAuthCoordinator.xcodeVersion == "26.0")

        let teamA = Team(identifier: "TEAMAAAA01", name: "Team A", type: .individual)
        let teamB = Team(identifier: "TEAMBBBB02", name: "Team B", type: .free)
        let teams = [teamA, teamB]

        #expect(try AppleAuthCoordinator.selectTeam(from: teams, preferredTeamID: "TEAMBBBB02") == teamB)
        #expect(try AppleAuthCoordinator.selectTeam(from: teams, preferredTeamID: " teambbbb02 ") == teamB)
        #expect(try AppleAuthCoordinator.selectTeam(from: teams, preferredTeamID: nil) == teamA)
        #expect(try AppleAuthCoordinator.selectTeam(from: teams, preferredTeamID: "   ") == teamA)

        #expect(throws: AuthCoordinatorError.teamNotFound("MISSING999")) {
            _ = try AppleAuthCoordinator.selectTeam(from: teams, preferredTeamID: "MISSING999")
        }
        #expect(throws: AuthCoordinatorError.self) {
            _ = try AppleAuthCoordinator.selectTeam(from: [], preferredTeamID: nil)
        }

        #expect(
            AppleAuthCoordinator.deviceAlreadyRegisteredMessage(
                for: DeveloperPortalError.deviceAlreadyRegistered(cause: "Device exists")
            ) == "Device exists"
        )
        #expect(
            AppleAuthCoordinator.deviceAlreadyRegisteredMessage(
                for: ServerError.underlyingError(code: 35, message: "Already registered")
            ) == "Already registered"
        )
        #expect(
            AppleAuthCoordinator.deviceAlreadyRegisteredMessage(
                for: ServerError.underlyingError(code: 9115, message: "App ID missing")
            ) == nil
        )
    }

    @Test func profileRenewalRefreshesTargetTeamAndMatchesNormalizedUDIDWithoutRegistration() async throws {
        let fixture = try Self.makeSigningFixture()
        let teamA = Team(identifier: "TEAMAAAA01", name: "Personal A", type: .individual)
        let teamB = Team(identifier: "TEAMBBBB02", name: "Personal B", type: .free)
        let account = Account(appleID: "dev@example.com", identifier: "1001")
        let authSession = Self.makeMockAuthSession(account: account)
        let appID = AppID(identifier: "APPID00001", name: "Sample", bundleIdentifier: "com.example.sample")

        let deviceUDIDHyphenated = "00008140-001122334455667A"
        let deviceUDIDNoHyphenLower = "00008140001122334455667a"

        let baselineData = try Self.makeMockProfileData(
            uuid: UUID().uuidString,
            name: "Baseline Profile",
            bundleID: appID.bundleIdentifier,
            teamID: teamB.identifier,
            expirationDate: Date().addingTimeInterval(3600),
            deviceUDIDs: [deviceUDIDNoHyphenLower],
            certDER: fixture.certDER,
            keychainGroups: ["\(teamB.identifier).\(appID.bundleIdentifier)"],
            appGroups: ["group.example.shared"]
        )
        let baselineParsed = try LocalDeviceManager.parseProfile(data: baselineData)

        let renewedData = try Self.makeMockProfileData(
            uuid: UUID().uuidString,
            name: "Renewed Profile",
            bundleID: appID.bundleIdentifier,
            teamID: teamB.identifier,
            expirationDate: Date().addingTimeInterval(7 * 86_400),
            deviceUDIDs: [deviceUDIDNoHyphenLower],
            certDER: fixture.certDER,
            keychainGroups: ["\(teamB.identifier).\(appID.bundleIdentifier)"],
            appGroups: ["group.example.shared"]
        )
        let renewedProfile = try ProvisioningProfile(data: renewedData)

        let staleTeamASnapshot = DeveloperPortalSnapshot(
            account: account,
            teams: [teamA, teamB],
            selectedTeam: teamA,
            certificates: [],
            devices: [],
            appIDs: [],
            profiles: []
        )
        let freshTeamBSnapshot = DeveloperPortalSnapshot(
            account: account,
            teams: [teamA, teamB],
            selectedTeam: teamB,
            certificates: [fixture.x509Certificate],
            devices: [Device(name: "Test iPhone", identifier: deviceUDIDNoHyphenLower, type: .iPhone, deviceID: "DEV1")],
            appIDs: [appID],
            profiles: []
        )

        let portal = MockRenewalPortalClient(
            refreshedSnapshot: freshTeamBSnapshot,
            registerResult: .success(.registered(deviceID: "DEV-NEW", identifier: deviceUDIDHyphenated)),
            downloadedProfiles: [appID.bundleIdentifier: renewedProfile]
        )
        let device = MockRenewalDeviceClient(
            connectedUDID: deviceUDIDHyphenated,
            installedApps: [InstalledApplication(bundleID: appID.bundleIdentifier, displayName: "Sample")]
        )
        let log = DiagnosticLog()
        let engine = ProfileRenewalEngine(portalClient: portal, deviceClient: device, diagnosticLog: log)

        let target = ManagedAppTarget(
            bundleID: appID.bundleIdentifier,
            teamID: teamB.identifier,
            displayName: "Sample",
            version: "1.0",
            buildNumber: "1"
        )
        let report = try await engine.renewApp(
            target,
            authSession: authSession,
            snapshot: staleTeamASnapshot,
            identity: fixture.identity,
            deviceUDID: " \(deviceUDIDNoHyphenLower) ",
            installedProfiles: [baselineParsed],
            documentsDirectory: FileManager.default.temporaryDirectory
        )

        #expect(report.allSucceeded)
        #expect(await portal.fetchedTeamIDs == [teamB.identifier])
        #expect(await portal.registeredIdentifiers.isEmpty)
        #expect(await portal.downloadedBundleIDs == [appID.bundleIdentifier])
        #expect(await device.installedRawProfiles == [renewedData])

        let events = await log.snapshot()
        let preflight = try #require(events.first(where: { $0.summary.contains("Renewal preflight:") }))
        #expect(preflight.summary.contains("teamID=\(teamB.identifier)"))
        #expect(preflight.summary.contains("teamType=Free"))
        #expect(preflight.summary.contains("certsCount=1"))
        #expect(preflight.summary.contains("devicesCount=1"))
        #expect(preflight.summary.contains("deviceUDIDPrefix=00008140…"))
        #expect(preflight.summary.contains("matchedInPortal=true"))
        #expect(!preflight.summary.contains(deviceUDIDHyphenated))
        #expect(!preflight.summary.contains(deviceUDIDNoHyphenLower))
    }

    @Test func profileRenewalAutoRegistersMissingDeviceAndHandlesCode35WithStrictProfileUDIDCheck() async throws {
        let fixture = try Self.makeSigningFixture()
        let team = Team(identifier: "TEAMCCCC03", name: "Personal C", type: .free)
        let account = Account(appleID: "dev@example.com", identifier: "1002")
        let authSession = Self.makeMockAuthSession(account: account)
        let appID = AppID(identifier: "APPID00002", name: "Demo", bundleIdentifier: "com.example.demo")
        let deviceUDID = "00008140-00AABBCCDDEEFF11"

        let baselineData = try Self.makeMockProfileData(
            uuid: UUID().uuidString,
            name: "Baseline",
            bundleID: appID.bundleIdentifier,
            teamID: team.identifier,
            expirationDate: Date().addingTimeInterval(3600),
            deviceUDIDs: [deviceUDID],
            certDER: fixture.certDER
        )
        let baselineParsed = try LocalDeviceManager.parseProfile(data: baselineData)

        let renewedWithDeviceData = try Self.makeMockProfileData(
            uuid: UUID().uuidString,
            name: "Renewed With Device",
            bundleID: appID.bundleIdentifier,
            teamID: team.identifier,
            expirationDate: Date().addingTimeInterval(7 * 86_400),
            deviceUDIDs: ["0000814000aabbccddeeff11"],
            certDER: fixture.certDER
        )
        let renewedWithDevice = try ProvisioningProfile(data: renewedWithDeviceData)

        let renewedWithoutDeviceData = try Self.makeMockProfileData(
            uuid: UUID().uuidString,
            name: "Renewed Missing Device",
            bundleID: appID.bundleIdentifier,
            teamID: team.identifier,
            expirationDate: Date().addingTimeInterval(7 * 86_400),
            deviceUDIDs: ["00008140-9999999999999999"],
            certDER: fixture.certDER
        )
        let renewedWithoutDevice = try ProvisioningProfile(data: renewedWithoutDeviceData)

        let emptyDevicesSnapshot = DeveloperPortalSnapshot(
            account: account,
            teams: [team],
            selectedTeam: team,
            certificates: [fixture.x509Certificate],
            devices: [],
            appIDs: [appID],
            profiles: []
        )
        let target = ManagedAppTarget(
            bundleID: appID.bundleIdentifier,
            teamID: team.identifier,
            displayName: "Demo",
            version: "1.0",
            buildNumber: "1"
        )

        // Subcase A: Missing device -> auto-register succeeds -> downloads & installs.
        let portalRegistered = MockRenewalPortalClient(
            refreshedSnapshot: emptyDevicesSnapshot,
            registerResult: .success(.registered(deviceID: "DEV99", identifier: deviceUDID)),
            downloadedProfiles: [appID.bundleIdentifier: renewedWithDevice]
        )
        let deviceA = MockRenewalDeviceClient(
            connectedUDID: deviceUDID,
            installedApps: [InstalledApplication(bundleID: appID.bundleIdentifier, displayName: "Demo")]
        )
        let logA = DiagnosticLog()
        let engineA = ProfileRenewalEngine(portalClient: portalRegistered, deviceClient: deviceA, diagnosticLog: logA)
        let reportA = try await engineA.renewApp(
            target,
            authSession: authSession,
            snapshot: emptyDevicesSnapshot,
            identity: fixture.identity,
            deviceUDID: deviceUDID,
            installedProfiles: [baselineParsed],
            documentsDirectory: FileManager.default.temporaryDirectory
        )
        #expect(reportA.allSucceeded)
        #expect(await portalRegistered.registeredIdentifiers == [deviceUDID])
        #expect(await deviceA.installedRawProfiles == [renewedWithDeviceData])
        let eventsA = await logA.snapshot()
        #expect(eventsA.contains(where: { $0.summary.contains("Renewal registerDevice result:") && $0.summary.contains("registered(") }))

        // Subcase B: Missing device -> registerDevice throws deviceAlreadyRegistered (code 35) -> treated as registered -> succeeds.
        let portalAlreadyReg = MockRenewalPortalClient(
            refreshedSnapshot: emptyDevicesSnapshot,
            registerResult: .failure(DeveloperPortalError.deviceAlreadyRegistered(cause: "Already in portal")),
            downloadedProfiles: [appID.bundleIdentifier: renewedWithDevice]
        )
        let deviceB = MockRenewalDeviceClient(
            connectedUDID: deviceUDID,
            installedApps: [InstalledApplication(bundleID: appID.bundleIdentifier, displayName: "Demo")]
        )
        let logB = DiagnosticLog()
        let engineB = ProfileRenewalEngine(portalClient: portalAlreadyReg, deviceClient: deviceB, diagnosticLog: logB)
        let reportB = try await engineB.renewApp(
            target,
            authSession: authSession,
            snapshot: emptyDevicesSnapshot,
            identity: fixture.identity,
            deviceUDID: deviceUDID,
            installedProfiles: [baselineParsed],
            documentsDirectory: FileManager.default.temporaryDirectory
        )
        #expect(reportB.allSucceeded)
        #expect(await portalAlreadyReg.registeredIdentifiers == [deviceUDID])
        let eventsB = await logB.snapshot()
        #expect(eventsB.contains(where: { $0.summary.contains("alreadyRegistered(code=35)") }))

        // Subcase C: registerDevice returns raw ServerError code 35, but downloaded profile STILL omits current device -> must fail strictly without installing.
        let portalCode35MissingInProfile = MockRenewalPortalClient(
            refreshedSnapshot: emptyDevicesSnapshot,
            registerResult: .failure(ServerError.underlyingError(code: 35, message: "Device already exists")),
            downloadedProfiles: [appID.bundleIdentifier: renewedWithoutDevice]
        )
        let deviceC = MockRenewalDeviceClient(
            connectedUDID: deviceUDID,
            installedApps: [InstalledApplication(bundleID: appID.bundleIdentifier, displayName: "Demo")]
        )
        let engineC = ProfileRenewalEngine(portalClient: portalCode35MissingInProfile, deviceClient: deviceC, diagnosticLog: DiagnosticLog())
        await #expect(throws: RenewalError.deviceNotRegistered(deviceUDID)) {
            _ = try await engineC.renewApp(
                target,
                authSession: authSession,
                snapshot: emptyDevicesSnapshot,
                identity: fixture.identity,
                deviceUDID: deviceUDID,
                installedProfiles: [baselineParsed],
                documentsDirectory: FileManager.default.temporaryDirectory
            )
        }
        #expect(await deviceC.installedRawProfiles.isEmpty)

        // Subcase D: Existing certificate missing on portal -> stops immediately without registering device or downloading profile.
        let missingCertSnapshot = DeveloperPortalSnapshot(
            account: account,
            teams: [team],
            selectedTeam: team,
            certificates: [],
            devices: [],
            appIDs: [appID],
            profiles: []
        )
        let portalMissingCert = MockRenewalPortalClient(
            refreshedSnapshot: missingCertSnapshot,
            registerResult: .success(.registered(deviceID: "DEV99", identifier: deviceUDID)),
            downloadedProfiles: [appID.bundleIdentifier: renewedWithDevice]
        )
        let deviceD = MockRenewalDeviceClient(
            connectedUDID: deviceUDID,
            installedApps: [InstalledApplication(bundleID: appID.bundleIdentifier, displayName: "Demo")]
        )
        let engineD = ProfileRenewalEngine(portalClient: portalMissingCert, deviceClient: deviceD, diagnosticLog: DiagnosticLog())
        await #expect(throws: RenewalError.certificateNotOnPortal) {
            _ = try await engineD.renewApp(
                target,
                authSession: authSession,
                snapshot: missingCertSnapshot,
                identity: fixture.identity,
                deviceUDID: deviceUDID,
                installedProfiles: [baselineParsed],
                documentsDirectory: FileManager.default.temporaryDirectory
            )
        }
        #expect(await portalMissingCert.registeredIdentifiers.isEmpty)
        #expect(await portalMissingCert.downloadedBundleIDs.isEmpty)
        #expect(await deviceD.installedRawProfiles.isEmpty)
    }

    @Test func renewalFailureDetailsOmitsSucceededComponentsAndRetainsFailures() {
        let previousLang = UserDefaults.standard.string(forKey: CoreL10n.defaultsKey)
        defer {
            if let previousLang {
                UserDefaults.standard.set(previousLang, forKey: CoreL10n.defaultsKey)
            } else {
                UserDefaults.standard.removeObject(forKey: CoreL10n.defaultsKey)
            }
        }
        CoreL10n.currentLanguage = .chinese

        let future = Date().addingTimeInterval(7 * 86_400)

        // 1. Batch renewal (3 apps, 4 components) all succeeded -> zero detail rows shown.
        let batchSuccess = [
            AppRenewalReport(
                mainBundleID: "com.example.keyboardapp",
                displayName: "Keyboard App",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.keyboardapp.ext", succeeded: true, newExpiration: future),
                    RenewalComponentOutcome(bundleID: "com.example.keyboardapp", succeeded: true, newExpiration: future)
                ]
            ),
            AppRenewalReport(
                mainBundleID: "com.example.strictrenewal",
                displayName: "Strict Renewal",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.strictrenewal", succeeded: true, newExpiration: future)
                ]
            ),
            AppRenewalReport(
                mainBundleID: "com.example.demoapp",
                displayName: "Demo App",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.demoapp", succeeded: true, newExpiration: future)
                ]
            )
        ]
        #expect(batchSuccess.allSatisfy { $0.allSucceeded })
        #expect(AppRenewalReport.failureDetails(from: batchSuccess).isEmpty)

        // 2. Single-app renewal succeeded -> zero detail rows shown.
        let singleSuccess = [batchSuccess[0]]
        #expect(singleSuccess[0].failedComponents.isEmpty)
        #expect(AppRenewalReport.failureDetails(from: singleSuccess).isEmpty)

        // 3. Mixed batch (succeeded components + failed components) -> only failures retained in order.
        let mixedBatch = [
            AppRenewalReport(
                mainBundleID: "com.example.keyboardapp",
                displayName: "Keyboard App",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.keyboardapp.ext", succeeded: false, errorMessage: "App ID not found"),
                    RenewalComponentOutcome(bundleID: "com.example.keyboardapp", succeeded: true, newExpiration: future)
                ]
            ),
            AppRenewalReport(
                mainBundleID: "com.example.strictrenewal",
                displayName: "Strict Renewal",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.strictrenewal", succeeded: true, newExpiration: future)
                ]
            ),
            AppRenewalReport(
                mainBundleID: "com.example.demoapp",
                displayName: "Demo App",
                components: [
                    RenewalComponentOutcome(bundleID: "com.example.demoapp", succeeded: false, errorMessage: "   ")
                ]
            )
        ]
        let failures = AppRenewalReport.failureDetails(from: mixedBatch)
        #expect(failures.count == 2)
        #expect(failures[0] == RenewalFailureDetail(
            mainBundleID: "com.example.keyboardapp",
            appDisplayName: "Keyboard App",
            bundleID: "com.example.keyboardapp.ext",
            errorMessage: "App ID not found"
        ))
        #expect(failures[1] == RenewalFailureDetail(
            mainBundleID: "com.example.demoapp",
            appDisplayName: "Demo App",
            bundleID: "com.example.demoapp",
            errorMessage: "续签失败"
        ))

        CoreL10n.currentLanguage = .english
        let enFailures = AppRenewalReport.failureDetails(from: [mixedBatch[2]])
        #expect(enFailures.first?.errorMessage == "Renewal failed")
    }

    @Test func selfIdentificationAndKeychainNamespaceFollowSanjBundleID() {
        let now = Date()
        let sanjID = "com.sanj.strictrenewal"
        let otherID = "com.sanj.otherapp"
        let profiles = [
            InstalledProfileSnapshot(
                uuid: "UUID-SANJ-SELF",
                name: "iOS Team Provisioning Profile: \(sanjID)",
                bundleID: sanjID,
                teamID: "TEAM123456",
                creationDate: now,
                expirationDate: now.addingTimeInterval(7 * 86_400),
                deviceUDIDs: ["00008140-0000000000000001"],
                certificateSHA256s: ["certsha"],
                keychainAccessGroups: ["TEAM123456.\(sanjID)"],
                applicationGroups: [],
                rawData: Data()
            ),
            InstalledProfileSnapshot(
                uuid: "UUID-OTHER",
                name: "iOS Team Provisioning Profile: \(otherID)",
                bundleID: otherID,
                teamID: "TEAM123456",
                creationDate: now,
                expirationDate: now.addingTimeInterval(6 * 86_400),
                deviceUDIDs: ["00008140-0000000000000001"],
                certificateSHA256s: ["certsha"],
                keychainAccessGroups: ["TEAM123456.\(otherID)"],
                applicationGroups: [],
                rawData: Data()
            )
        ]
        let installed = [
            InstalledApplication(bundleID: sanjID, displayName: "Strict Renewal"),
            InstalledApplication(bundleID: otherID, displayName: "Other App")
        ]

        let targets = LocalDeviceManager.discoverTargets(
            from: profiles,
            installedApps: installed,
            teamID: "TEAM123456",
            certificateSHA256: "certsha",
            deviceUDID: "00008140-0000000000000001",
            selfBundleID: sanjID
        )
        #expect(targets.count == 2)
        let selfTarget = targets.first(where: { $0.bundleID == sanjID })
        let otherTarget = targets.first(where: { $0.bundleID == otherID })
        #expect(selfTarget?.isSelfApp == true)
        #expect(selfTarget?.displayName == "Strict Renewal")
        #expect(otherTarget?.isSelfApp == false)

        let store = SigningIdentityStore(service: sanjID, accessGroup: "TEAM123456.\(sanjID)")
        let attrs = store.localOnlyStorageAttributes(account: "strictRenewal.activeIdentity.v2", data: Data("01".utf8))
        #expect(attrs[kSecAttrService as String] as? String == sanjID)
        #expect(attrs[kSecAttrAccessGroup as String] as? String == "TEAM123456.\(sanjID)")
        #expect(attrs[kSecAttrSynchronizable as String] as? Bool == false)
    }

    @Test func readSecurityScopedPKCS12DataPreloadsBytesBeforePassphraseAndRejectsEmptyOrMissing() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("sr-p12-preload-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Empty file rejected with clear error
        let emptyURL = tempDir.appendingPathComponent("empty.p12")
        try Data().write(to: emptyURL)
        #expect(throws: IdentityStoreError.emptyPKCS12File) {
            try SigningIdentityStore.readSecurityScopedPKCS12Data(from: emptyURL)
        }
        #expect(!(IdentityStoreError.emptyPKCS12File.errorDescription ?? "").isEmpty)

        // Missing file throws
        let missingURL = tempDir.appendingPathComponent("missing.p12")
        #expect(throws: (any Error).self) {
            try SigningIdentityStore.readSecurityScopedPKCS12Data(from: missingURL)
        }

        // Valid .p12 preloaded into memory succeeds even after original URL becomes unavailable
        let keyURL = tempDir.appendingPathComponent("preload.key")
        let crtURL = tempDir.appendingPathComponent("preload.crt")
        let p12URL = tempDir.appendingPathComponent("preload.p12")

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyURL.path, "-out", crtURL.path,
            "-days", "1", "-subj", "/CN=StrictRenewal Preload Identity"
        ]
        try gen.run()
        gen.waitUntilExit()
        #expect(gen.terminationStatus == 0)

        let export = Process()
        export.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        export.arguments = [
            "pkcs12", "-export",
            "-inkey", keyURL.path, "-in", crtURL.path,
            "-out", p12URL.path, "-passout", "pass:preloadpass"
        ]
        try export.run()
        export.waitUntilExit()
        #expect(export.terminationStatus == 0)

        let preloadedData = try SigningIdentityStore.readSecurityScopedPKCS12Data(from: p12URL)
        #expect(!preloadedData.isEmpty)

        // Simulate security-scoped resource revocation/removal before passphrase submission
        try fm.removeItem(at: p12URL)
        #expect(!fm.fileExists(atPath: p12URL.path))

        let uniqueService = "com.sanj.strictrenewal.preload.\(UUID().uuidString)"
        let store = SigningIdentityStore(service: uniqueService)
        let imported = try store.importAndStorePKCS12(preloadedData, passphrase: "preloadpass")
        #expect(imported.commonName.contains("StrictRenewal Preload Identity"))

        let blobStore = LocalKeychainBlobStore(service: uniqueService)
        try? blobStore.delete(account: "strictRenewal.activeIdentity.v2")
        try? blobStore.delete(account: "strictRenewal.identity.v2.\(imported.serialNumber)")
    }

    // MARK: - Renewal Test Helpers

    private struct SigningFixture {
        let identity: LoadedSigningIdentity
        let certDER: Data
        let x509Certificate: X509Certificate
    }

    private static func makeSigningFixture() throws -> SigningFixture {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("sr-renew-fixture-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let keyURL = tempDir.appendingPathComponent("test.key")
        let crtURL = tempDir.appendingPathComponent("test.crt")
        let p12URL = tempDir.appendingPathComponent("test.p12")

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyURL.path, "-out", crtURL.path,
            "-days", "1", "-subj", "/CN=StrictRenewal Renewal Test"
        ]
        try gen.run()
        gen.waitUntilExit()
        #expect(gen.terminationStatus == 0)

        let export = Process()
        export.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        export.arguments = [
            "pkcs12", "-export",
            "-inkey", keyURL.path, "-in", crtURL.path,
            "-out", p12URL.path, "-passout", "pass:fixturepass"
        ]
        try export.run()
        export.waitUntilExit()
        #expect(export.terminationStatus == 0)

        let p12Data = try Data(contentsOf: p12URL)
        let store = SigningIdentityStore(service: "com.sanj.strictrenewal.fixture")
        let extracted = try store.verifyAndExtractPKCS12(p12Data, passphrase: "fixturepass")
        let certDER = SecCertificateCopyData(extracted.certificate) as Data
        let x509 = try #require(X509Certificate(data: certDER, identifier: "CERT001"))
        let loaded = LoadedSigningIdentity(
            certificateSHA256: extracted.certificateSHA256,
            commonName: "StrictRenewal Renewal Test",
            serialNumber: "01",
            identity: extracted.identity
        )
        return SigningFixture(identity: loaded, certDER: certDER, x509Certificate: x509)
    }

    private static func makeMockAuthSession(account: Account) -> AuthSession {
        let anisette = AnisetteData(
            machineID: "mid",
            oneTimePassword: "otp",
            localUserID: "luid",
            routingInfo: "rinfo",
            deviceID: "devid",
            serialNumber: "serial",
            clientInfo: "<MacBookPro13,3>",
            userAgent: "akd/1.0",
            clientTime: "2026-12-22T00:00:00Z",
            locale: "en_US",
            timeZone: "UTC"
        )
        let session = Session(
            dsid: "123456",
            authToken: "mock-token",
            anisetteData: anisette,
            xcodeVersion: AppleAuthCoordinator.xcodeVersion
        )
        return AuthSession(account: account, session: session)
    }

    private static func makeMockProfileData(
        uuid: String,
        name: String,
        bundleID: String,
        teamID: String,
        expirationDate: Date,
        deviceUDIDs: [String],
        certDER: Data,
        keychainGroups: [String] = [],
        appGroups: [String] = []
    ) throws -> Data {
        var entitlements: [String: Any] = [
            "application-identifier": "\(teamID).\(bundleID)"
        ]
        if !keychainGroups.isEmpty {
            entitlements["keychain-access-groups"] = keychainGroups
        }
        if !appGroups.isEmpty {
            entitlements["com.apple.security.application-groups"] = appGroups
        }
        let plist: [String: Any] = [
            "UUID": uuid,
            "Name": name,
            "TeamName": "Personal Team",
            "TeamIdentifier": [teamID],
            "CreationDate": Date().addingTimeInterval(-60),
            "ExpirationDate": expirationDate,
            "ProvisionedDevices": deviceUDIDs,
            "DeveloperCertificates": [certDER],
            "Entitlements": entitlements
        ]
        let xmlData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        return Data([0x30, 0x80]) + xmlData + Data([0x00, 0x00])
    }
}

private actor MockRenewalPortalClient: RenewalPortalClient {
    let refreshedSnapshot: DeveloperPortalSnapshot
    let registerResult: Result<DeviceRegistrationOutcome, any Error>
    let downloadedProfiles: [String: ProvisioningProfile]

    private(set) var fetchedTeamIDs: [String?] = []
    private(set) var registeredIdentifiers: [String] = []
    private(set) var downloadedBundleIDs: [String] = []

    init(
        refreshedSnapshot: DeveloperPortalSnapshot,
        registerResult: Result<DeviceRegistrationOutcome, any Error>,
        downloadedProfiles: [String: ProvisioningProfile]
    ) {
        self.refreshedSnapshot = refreshedSnapshot
        self.registerResult = registerResult
        self.downloadedProfiles = downloadedProfiles
    }

    func fetchDeveloperSnapshot(authSession: AuthSession, teamID: String?) async throws -> DeveloperPortalSnapshot {
        fetchedTeamIDs.append(teamID)
        return refreshedSnapshot
    }

    func registerDevice(
        name: String,
        identifier: String,
        type: DeviceType,
        team: Team,
        session: Session
    ) async throws -> DeviceRegistrationOutcome {
        registeredIdentifiers.append(identifier)
        return try registerResult.get()
    }

    func downloadOrUpdateProfile(
        for appID: AppID,
        team: Team,
        certificateID: String,
        deviceIDs: [String],
        session: Session
    ) async throws -> ProvisioningProfile {
        downloadedBundleIDs.append(appID.bundleIdentifier)
        guard let profile = downloadedProfiles[appID.bundleIdentifier] else {
            throw RenewalError.appIDNotFound(appID.bundleIdentifier)
        }
        return profile
    }
}

private actor MockRenewalDeviceClient: RenewalDeviceClient {
    let connectedUDID: String
    let installedApps: [InstalledApplication]
    private(set) var installedRawProfiles: [Data] = []

    init(connectedUDID: String, installedApps: [InstalledApplication]) {
        self.connectedUDID = connectedUDID
        self.installedApps = installedApps
    }

    func ensureConnected(documentsDirectory: URL) async throws -> String {
        connectedUDID
    }

    func readInstalledApplications(documentsDirectory: URL, profileBundleIDs: Set<String>) async throws -> [InstalledApplication] {
        installedApps
    }

    func installProfile(_ data: Data, documentsDirectory: URL) async throws {
        installedRawProfiles.append(data)
    }

    func readInstalledProfiles(documentsDirectory: URL) async throws -> [InstalledProfileSnapshot] {
        try installedRawProfiles.map { try LocalDeviceManager.parseProfile(data: $0) }
    }
}
