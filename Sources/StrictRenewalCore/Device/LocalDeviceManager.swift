import Crypto
import Foundation
#if canImport(Minimuxer)
import Minimuxer
#endif
import Security
import SideSign

public struct InstalledProfileSnapshot: Sendable, Equatable {
    public let uuid: String
    public let name: String
    public let bundleID: String
    public let teamID: String
    public let creationDate: Date
    public let expirationDate: Date
    public let deviceUDIDs: Set<String>
    public let certificateSHA256s: Set<String>
    public let keychainAccessGroups: Set<String>
    public let applicationGroups: Set<String>
    public let rawData: Data

    public init(
        uuid: String,
        name: String,
        bundleID: String,
        teamID: String,
        creationDate: Date,
        expirationDate: Date,
        deviceUDIDs: Set<String>,
        certificateSHA256s: Set<String>,
        keychainAccessGroups: Set<String>,
        applicationGroups: Set<String>,
        rawData: Data
    ) {
        self.uuid = uuid
        self.name = name
        self.bundleID = bundleID
        self.teamID = teamID
        self.creationDate = creationDate
        self.expirationDate = expirationDate
        self.deviceUDIDs = deviceUDIDs
        self.certificateSHA256s = certificateSHA256s
        self.keychainAccessGroups = keychainAccessGroups
        self.applicationGroups = applicationGroups
        self.rawData = rawData
    }
}

public enum LocalDeviceError: Error, LocalizedError, Equatable, Sendable {
    case missingPairingFile
    case deviceNotReady(String)
    case udidUnavailable
    case invalidProfileCMS(String)
    case profileInstallFailed(String)

    public var errorDescription: String? {
        switch self {
        case .missingPairingFile: CoreL10n.tr("未找到设备配对文件（ALTPairingFile.mobiledevicepairing）。", "Device pairing file (ALTPairingFile.mobiledevicepairing) not found or invalid.")
        case .deviceNotReady(let detail): CoreL10n.tr("本地设备通信未就绪（请确认 LocalDevVPN 已连接）：\(detail)", "Local device communication not ready (ensure LocalDevVPN is connected): \(detail)")
        case .udidUnavailable: CoreL10n.tr("无法读取当前设备 UDID。", "Unable to read device UDID.")
        case .invalidProfileCMS(let detail): CoreL10n.tr("描述文件 CMS 解析失败：\(detail)", "Provisioning profile CMS parsing failed: \(detail)")
        case .profileInstallFailed(let detail): CoreL10n.tr("设备安装描述文件失败：\(detail)", "Failed to install provisioning profile on device: \(detail)")
        }
    }
}

/// Parses `.mobileprovision` CMS payloads and communicates with the local device via Minimuxer.
public actor LocalDeviceManager {
    private var started = false

    public init() {}

    public nonisolated static func loadPairingContent(from pairingURL: URL) throws -> String {
        guard FileManager.default.fileExists(atPath: pairingURL.path) else {
            throw LocalDeviceError.missingPairingFile
        }
        let raw = try Data(contentsOf: pairingURL)
        if let utf8 = String(data: raw, encoding: .utf8) {
            let trimmed = utf8.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("<") || trimmed.hasPrefix("{") {
                return utf8
            }
        }
        let plist = try PropertyListSerialization.propertyList(from: raw, format: nil)
        guard let dict = plist as? [String: Any], !dict.isEmpty else {
            throw LocalDeviceError.missingPairingFile
        }
        let xmlData = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        guard let xmlString = String(data: xmlData, encoding: .utf8) else {
            throw LocalDeviceError.missingPairingFile
        }
        return xmlString
    }

    public nonisolated static func installPairingFile(from sourceURL: URL, toDocuments documentsDirectory: URL) throws {
        let xmlString = try loadPairingContent(from: sourceURL)
        guard let xmlData = xmlString.data(using: .utf8) else {
            throw LocalDeviceError.missingPairingFile
        }
        try FileManager.default.createDirectory(at: documentsDirectory, withIntermediateDirectories: true)
        let destURL = documentsDirectory.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        try xmlData.write(to: destURL, options: .atomic)
    }

    public func ensureConnected(documentsDirectory: URL) async throws -> String {
        let pairingURL = documentsDirectory.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        let pairingContent = try Self.loadPairingContent(from: pairingURL)
        #if canImport(Minimuxer)
        let minimuxer = Minimuxer.shared()
        if !started {
            let binding = ConnectionConfigBinding(
                setTunnelIfaceIp: { _ in },
                setTunnelPeerIp: { _ in },
                setTunnelPeerSubnetMask: { _ in },
                setTunnelPeerReachable: { _ in },
                setTunnelIfaceSubnetMask: { _ in },
                getRemoteServerIp: { "" },
                setRemoteReachable: { _ in },
                getOverrideTunnelPeerIp: { "" },
                setOverrideTunnelPeerReachable: { _ in },
                getConnectionMode: { .localVPN }
            )
            await minimuxer.core.bindConnectionConfig(binding)
            await minimuxer.network.start()
            try await minimuxer.core.start(pairingFile: pairingContent, mountPath: documentsDirectory.path)
            started = true
        }
        let readiness = await minimuxer.core.isReady(withNetworkCheck: true, withDDIMountCheck: false)
        if case .failure(let err) = readiness {
            throw LocalDeviceError.deviceNotReady(minimuxer.core.describeError(err))
        }
        guard let udid = try await minimuxer.core.fetchUDID(), !udid.isEmpty else {
            throw LocalDeviceError.udidUnavailable
        }
        return udid
        #else
        throw LocalDeviceError.deviceNotReady("Minimuxer is only available on iOS")
        #endif
    }

    public func readInstalledProfiles(documentsDirectory: URL) async throws -> [InstalledProfileSnapshot] {
        #if canImport(Minimuxer)
        _ = try await ensureConnected(documentsDirectory: documentsDirectory)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("sr-profiles-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        _ = try await Minimuxer.shared().core.dumpProfiles(docsPath: tempDir.path)
        let provisionDir = tempDir.appendingPathComponent("PROVISION", isDirectory: true)
        guard FileManager.default.fileExists(atPath: provisionDir.path) else { return [] }
        let files = try FileManager.default.contentsOfDirectory(at: provisionDir, includingPropertiesForKeys: nil)
        return files.filter { $0.pathExtension.lowercased() == "mobileprovision" }
            .compactMap { url in
                guard let data = try? Data(contentsOf: url) else { return nil }
                return try? Self.parseProfile(data: data)
            }
        #else
        throw LocalDeviceError.deviceNotReady("Minimuxer is only available on iOS")
        #endif
    }

    public func installProfile(_ data: Data, documentsDirectory: URL) async throws {
        #if canImport(Minimuxer)
        _ = try await ensureConnected(documentsDirectory: documentsDirectory)
        do {
            try await Minimuxer.shared().core.installProvisioningProfile(profile: data)
        } catch {
            throw LocalDeviceError.profileInstallFailed(error.localizedDescription)
        }
        #else
        throw LocalDeviceError.deviceNotReady("Minimuxer is only available on iOS")
        #endif
    }

    public func fetchInstalledAppDisplayNames(bundleIDs: [String], documentsDirectory: URL) async -> [String: String] {
        guard !bundleIDs.isEmpty else { return [:] }
        #if canImport(Minimuxer)
        do {
            _ = try await ensureConnected(documentsDirectory: documentsDirectory)
            return try await Minimuxer.shared().core.fetchAppDisplayNames(bundleIds: bundleIDs)
        } catch {
            return [:]
        }
        #else
        return [:]
        #endif
    }

    public func fetchAppIconPNGData(bundleID: String, documentsDirectory: URL) async -> Data? {
        #if canImport(Minimuxer)
        do {
            _ = try await ensureConnected(documentsDirectory: documentsDirectory)
            let data = try await Minimuxer.shared().core.fetchAppIconPNGData(bundleId: bundleID)
            return data.isEmpty ? nil : data
        } catch {
            return nil
        }
        #else
        return nil
        #endif
    }

    /// Dynamically discovers renewable apps and extensions from on-device provisioning profiles
    /// matching the active Team, certificate SHA-256, and device UDID (no hardcoded targets or limits).
    public nonisolated static func discoverTargets(
        from profiles: [InstalledProfileSnapshot],
        teamID: String,
        certificateSHA256: String,
        deviceUDID: String,
        selfBundleID: String?,
        portalAppNames: [String: String] = [:],
        selfDisplayName: String? = nil
    ) -> [ManagedAppTarget] {
        let certHash = certificateSHA256.lowercased()
        let now = Date()
        let matching = profiles.filter { profile in
            profile.teamID == teamID
                && profile.deviceUDIDs.contains(deviceUDID)
                && profile.certificateSHA256s.contains(certHash)
                && profile.creationDate <= now.addingTimeInterval(300)
        }

        // Deduplicate by bundleID keeping the latest-expiring profile per bundleID.
        var latestByBundleID: [String: InstalledProfileSnapshot] = [:]
        for profile in matching {
            if let existing = latestByBundleID[profile.bundleID] {
                if profile.expirationDate > existing.expirationDate {
                    latestByBundleID[profile.bundleID] = profile
                }
            } else {
                latestByBundleID[profile.bundleID] = profile
            }
        }

        let allBundleIDs = Set(latestByBundleID.keys)
        var extensionParents: [String: String] = [:]
        for id in allBundleIDs {
            if let parent = allBundleIDs
                .filter({ $0 != id && id.hasPrefix($0 + ".") })
                .max(by: { $0.count < $1.count }) {
                extensionParents[id] = parent
            }
        }

        let mainIDs = allBundleIDs.filter { extensionParents[$0] == nil }.sorted()
        return mainIDs.compactMap { mainID in
            guard let mainProfile = latestByBundleID[mainID] else { return nil }
            let isSelf = (mainID == selfBundleID)
            let appTitle = friendlyAppName(
                bundleID: mainID,
                profileName: mainProfile.name,
                portalAppNames: portalAppNames,
                isSelfApp: isSelf,
                selfDisplayName: selfDisplayName
            )
            let extTargets = allBundleIDs
                .filter { extensionParents[$0] == mainID }
                .sorted()
                .compactMap { extID -> ManagedExtensionTarget? in
                    guard let extProfile = latestByBundleID[extID] else { return nil }
                    let extTitle = friendlyAppName(
                        bundleID: extID,
                        profileName: extProfile.name,
                        portalAppNames: portalAppNames,
                        isSelfApp: false,
                        selfDisplayName: nil
                    )
                    return ManagedExtensionTarget(
                        bundleID: extID,
                        displayName: extTitle,
                        profileExpiration: extProfile.expirationDate
                    )
                }
            return ManagedAppTarget(
                bundleID: mainID,
                teamID: teamID,
                displayName: appTitle,
                version: "",
                buildNumber: "",
                profileExpiration: mainProfile.expirationDate,
                extensions: extTargets,
                isSelfApp: isSelf
            )
        }
    }

    private nonisolated static func friendlyAppName(
        bundleID: String,
        profileName: String,
        portalAppNames: [String: String],
        isSelfApp: Bool,
        selfDisplayName: String?
    ) -> String {
        if isSelfApp, let selfDisplayName, !selfDisplayName.isEmpty {
            return selfDisplayName
        }
        if let portalName = portalAppNames[bundleID]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !portalName.isEmpty,
           !portalName.hasPrefix("XC ") {
            return portalName
        }
        let cleanedProfile = profileName
            .replacingOccurrences(of: "iOS Team Provisioning Profile: ", with: "")
            .replacingOccurrences(of: "XC iOS: ", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanedProfile.isEmpty && cleanedProfile != bundleID && !cleanedProfile.contains("*") {
            return cleanedProfile
        }
        if let last = bundleID.split(separator: ".").last {
            return String(last).capitalized
        }
        return bundleID
    }

    /// Parses a `.mobileprovision` CMS signed plist.
    public nonisolated static func parseProfile(data: Data) throws -> InstalledProfileSnapshot {
        let plistData = try extractEmbeddedPlistXML(from: data)

        guard let plist = try PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
              let uuid = plist["UUID"] as? String,
              let name = plist["Name"] as? String,
              let creationDate = plist["CreationDate"] as? Date,
              let expirationDate = plist["ExpirationDate"] as? Date,
              let entitlements = plist["Entitlements"] as? [String: Any],
              let appIdentifier = entitlements["application-identifier"] as? String,
              let teamIDs = plist["TeamIdentifier"] as? [String],
              let teamID = teamIDs.first else {
            throw LocalDeviceError.invalidProfileCMS("Missing required provisioning profile fields")
        }

        let prefix = teamID + "."
        let bundleID = appIdentifier.hasPrefix(prefix) ? String(appIdentifier.dropFirst(prefix.count)) : appIdentifier
        let devices = Set(plist["ProvisionedDevices"] as? [String] ?? [])
        let certs = (plist["DeveloperCertificates"] as? [Data] ?? []).map { der in
            SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        }
        let keychainGroups = Set(entitlements["keychain-access-groups"] as? [String] ?? [])
        let appGroups = Set(entitlements["com.apple.security.application-groups"] as? [String] ?? [])

        return InstalledProfileSnapshot(
            uuid: uuid,
            name: name,
            bundleID: bundleID,
            teamID: teamID,
            creationDate: creationDate,
            expirationDate: expirationDate,
            deviceUDIDs: devices,
            certificateSHA256s: Set(certs),
            keychainAccessGroups: keychainGroups,
            applicationGroups: appGroups,
            rawData: data
        )
    }

    public nonisolated static func certificateSHA256Hex(_ derData: Data) -> String {
        SHA256.hash(data: derData).map { String(format: "%02x", $0) }.joined()
    }

    private nonisolated static func extractEmbeddedPlistXML(from data: Data) throws -> Data {
        guard let startRange = data.range(of: Data("<?xml".utf8)),
              let endRange = data.range(of: Data("</plist>".utf8), in: startRange.lowerBound..<data.endIndex) else {
            throw LocalDeviceError.invalidProfileCMS("Unable to locate plist inside CMS payload")
        }
        return data.subdata(in: startRange.lowerBound..<endRange.upperBound)
    }
}
