import Crypto
import Darwin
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

/// Real app inventory from installation_proxy, independent of provisioning profiles.
public struct InstalledApplication: Sendable, Equatable {
    public let bundleID: String
    public let displayName: String?
    public let version: String
    public let buildNumber: String
    public let extensions: Set<String>

    public init(bundleID: String, displayName: String? = nil, version: String = "",
                buildNumber: String = "", extensions: Set<String> = []) {
        self.bundleID = bundleID
        self.displayName = displayName
        self.version = version
        self.buildNumber = buildNumber
        self.extensions = extensions
    }
}

public struct LocalVPNProbeSnapshot: Equatable, Sendable {
    public let usesCellular: Bool
    public let usesWifi: Bool
    public let usesWired: Bool
    public let hasIPv4UTun: Bool
    public let probeErrnoCodes: [Int32]

    public init(
        usesCellular: Bool,
        usesWifi: Bool,
        usesWired: Bool = false,
        hasIPv4UTun: Bool,
        probeErrnoCodes: [Int32]
    ) {
        self.usesCellular = usesCellular
        self.usesWifi = usesWifi
        self.usesWired = usesWired
        self.hasIPv4UTun = hasIPv4UTun
        self.probeErrnoCodes = probeErrnoCodes
    }

    /// True when the active path is cellular-only (no Wi-Fi/wired), an IPv4 `utun` tunnel is present,
    /// and a local TCP probe failed with `ECONNREFUSED` (POSIX errno 61).
    public var isCellularLocalServiceRefused: Bool {
        usesCellular
            && !usesWifi
            && !usesWired
            && hasIPv4UTun
            && probeErrnoCodes.contains(ECONNREFUSED)
    }
}

public enum LocalDeviceConnectionFailureKind: Equatable, Sendable {
    case noConnection
    case noVPN
    case noDevice
    case notReachable
    case invalidVPN
    case connect
    case muxerNotListening
    case invalidPairing
    case pairingNotLoaded
    case other
}

public enum LocalDeviceError: Error, LocalizedError, Equatable, Sendable {
    case missingPairingFile
    case deviceNotReady(String)
    case networkUnavailable(String)
    case vpnDisconnected(String)
    case cellularLocalServiceUnavailable
    case endpointUnavailable(String)
    case pairingInvalid(String)
    case inventoryUnavailable
    case unverifiedTarget
    case udidUnavailable
    case invalidProfileCMS(String)
    case profileInstallFailed(String)

    public var errorDescription: String? {
        switch self {
        case .missingPairingFile: CoreL10n.tr("未找到设备配对文件（.rppairing 或 ALTPairingFile.mobiledevicepairing）。", "Device pairing file (.rppairing or ALTPairingFile.mobiledevicepairing) not found.")
        case .deviceNotReady(let detail): CoreL10n.tr("本地设备通信未就绪：\(detail)", "Local device communication not ready: \(detail)")
        case .networkUnavailable(let detail): CoreL10n.tr("网络不可用：\(detail)", "Network unavailable: \(detail)")
        case .vpnDisconnected(let detail): CoreL10n.tr("VPN 未连接：\(detail)", "VPN disconnected: \(detail)")
        case .cellularLocalServiceUnavailable: CoreL10n.tr("纯蜂窝网络下 iOS 未开启本地设备服务，请连接任意 Wi-Fi（或个人热点）后重试", "iOS local device service is unavailable over cellular-only networks. Connect to any Wi-Fi (or Personal Hotspot) and try again.")
        case .endpointUnavailable(let detail): CoreL10n.tr("设备服务端点不可达：\(detail)", "Device service endpoint unreachable: \(detail)")
        case .pairingInvalid(let detail): CoreL10n.tr("配对或设备身份验证失败：\(detail)", "Pairing or device identity verification failed: \(detail)")
        case .inventoryUnavailable: CoreL10n.tr("无法核实已安装应用清单。", "Installed application inventory could not be verified.")
        case .unverifiedTarget: CoreL10n.tr("目标应用或扩展尚未核实，请重新扫描。", "App or extension is unverified; rescan first.")
        case .udidUnavailable: CoreL10n.tr("无法读取当前设备 UDID。", "Unable to read device UDID.")
        case .invalidProfileCMS(let detail): CoreL10n.tr("描述文件 CMS 解析失败：\(detail)", "Provisioning profile CMS parsing failed: \(detail)")
        case .profileInstallFailed(let detail): CoreL10n.tr("设备安装描述文件失败：\(detail)", "Failed to install provisioning profile on device: \(detail)")
        }
    }
}

/// Parses `.mobileprovision` CMS payloads and communicates with the local device via Minimuxer.
public actor LocalDeviceManager {
    private let diagnosticLog: DiagnosticLog?
    private let portDiscovery: RemotePairingPortDiscovery
    private var started = false
    private var loadedPairingSHA256: String?
    private var lastAppliedPortConfig: RemotePairingPortConfiguration?
    private var lastPortResolution: RemotePairingPortResolution?
    private var scanSessionVerified = false
    private var emproxyStarted = false

    public init(
        diagnosticLog: DiagnosticLog? = nil,
        portDiscovery: RemotePairingPortDiscovery = RemotePairingPortDiscovery()
    ) {
        self.diagnosticLog = diagnosticLog
        self.portDiscovery = portDiscovery
    }

    /// Marks the start of a fresh user/app scan so `.rppairing` port discovery and connection diagnostics refresh once.
    public func beginScanSession() {
        scanSessionVerified = false
    }

    private func recordDiagnostic(succeeded: Bool, summary: String) async {
        guard let diagnosticLog else { return }
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: succeeded,
            summary: summary
        ))
    }

    public nonisolated static func normalizeUDID(_ raw: String) -> String {
        raw.components(separatedBy: .whitespacesAndNewlines)
            .joined()
            .replacingOccurrences(of: "-", with: "")
            .uppercased()
    }

    public nonisolated static func udidsMatch(_ lhs: String, _ rhs: String) -> Bool {
        let left = normalizeUDID(lhs)
        let right = normalizeUDID(rhs)
        return !left.isEmpty && left == right
    }

    public nonisolated static func containsNormalizedUDID<S: Sequence>(
        _ udids: S,
        matching target: String
    ) -> Bool where S.Element == String {
        let normalizedTarget = normalizeUDID(target)
        guard !normalizedTarget.isEmpty else { return false }
        return udids.contains { normalizeUDID($0) == normalizedTarget }
    }

    public nonisolated static func redactedUDIDFeature(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = String(trimmed.prefix(8))
        let ellipsis = trimmed.count > 8 ? "…" : ""
        let hasHyphen = trimmed.contains("-")
        let hasLower = trimmed.range(of: "[a-z]", options: .regularExpression) != nil
        let hasUpper = trimmed.range(of: "[A-Z]", options: .regularExpression) != nil
        let caseTag = hasLower && hasUpper ? "mixed" : (hasLower ? "lower" : (hasUpper ? "upper" : "digit"))
        return "\(prefix)\(ellipsis)(len=\(trimmed.count),hyphen=\(hasHyphen),case=\(caseTag))"
    }

    public nonisolated static func formatConnectionDiagnostic(
        protocolKind: PairingProtocolKind,
        port: UInt16,
        bonjourPort: UInt16?,
        candidates: [UInt16] = [],
        detail: String? = nil
    ) -> String {
        var parts: [String] = [
            "protocol=\(protocolKind.rawValue)",
            "port=\(port)",
            "bonjourPort=\(bonjourPort.map(String.init) ?? "none")"
        ]
        if !candidates.isEmpty {
            parts.append("candidates=[\(candidates.map(String.init).joined(separator: ","))]")
        }
        if let detail, !detail.isEmpty {
            parts.append(detail)
        }
        return parts.joined(separator: " ")
    }

    public nonisolated static func loadValidatedPairingFile(from pairingURL: URL) throws -> ValidatedPairingFile {
        do {
            return try PairingFileValidator.validate(fileURL: pairingURL)
        } catch PairingFileValidationError.fileNotFound {
            throw LocalDeviceError.missingPairingFile
        } catch {
            throw LocalDeviceError.pairingInvalid(error.localizedDescription)
        }
    }

    public nonisolated static func loadPairingContent(from pairingURL: URL) throws -> String {
        try loadValidatedPairingFile(from: pairingURL).canonicalXMLContent
    }

    @discardableResult
    public nonisolated static func installPairingFile(from sourceURL: URL, toDocuments documentsDirectory: URL) throws -> ValidatedPairingFile {
        let validated = try loadValidatedPairingFile(from: sourceURL)
        guard let xmlData = validated.canonicalXMLContent.data(using: .utf8) else {
            throw LocalDeviceError.missingPairingFile
        }
        try FileManager.default.createDirectory(at: documentsDirectory, withIntermediateDirectories: true)
        let destURL = documentsDirectory.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        try xmlData.write(to: destURL, options: .atomic)
        return validated
    }

    public func ensureConnected(documentsDirectory: URL) async throws -> String {
        let pairingURL = documentsDirectory.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        let validatedPairing = try Self.loadValidatedPairingFile(from: pairingURL)
        let pairingContent = validatedPairing.canonicalXMLContent
        #if canImport(Minimuxer)
        let minimuxer = Minimuxer.shared()
        let currentPortConfig = portDiscovery.currentConfiguration
        let pairingChanged = started && loadedPairingSHA256 != validatedPairing.contentSHA256
        let portConfigChanged = lastAppliedPortConfig != currentPortConfig

        if started && !pairingChanged && !portConfigChanged && scanSessionVerified {
            let fastReadiness = await minimuxer.core.isReady(withNetworkCheck: true, withDDIMountCheck: false)
            if case .success = fastReadiness {
                return try await verifyAuthenticatedDeviceUDID(using: minimuxer)
            }
            scanSessionVerified = false
        }

        let candidatePorts: [UInt16]
        if validatedPairing.protocolKind == .rppairing {
            let resolution = await portDiscovery.resolveCandidates(preferredIdentifier: validatedPairing.identifier)
            lastPortResolution = resolution
            lastAppliedPortConfig = currentPortConfig
            candidatePorts = resolution.candidates
            minimuxer.gateway.setPort(resolution.primaryPort, for: .rppairing)
        } else {
            lastPortResolution = nil
            lastAppliedPortConfig = currentPortConfig
            candidatePorts = [MinimuxerConstants.lockdowndPort]
        }

        let bonjourPort = lastPortResolution?.bonjourPort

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
            loadedPairingSHA256 = validatedPairing.contentSHA256
        } else if pairingChanged {
            do {
                try await minimuxer.core.reinitializePairingData(pairingFile: pairingContent)
                loadedPairingSHA256 = validatedPairing.contentSHA256
                await recordDiagnostic(
                    succeeded: true,
                    summary: "Pairing file hot-switched: \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: minimuxer.gateway.servicePort, bonjourPort: bonjourPort, detail: "id=\(validatedPairing.identifierPrefix)"))"
                )
            } catch {
                started = false
                loadedPairingSHA256 = nil
                scanSessionVerified = false
                throw LocalDeviceError.pairingInvalid(error.localizedDescription)
            }
        }

        if validatedPairing.protocolKind == .rppairing, let firstPort = candidatePorts.first {
            minimuxer.gateway.setPort(firstPort, for: .rppairing)
        }
        await minimuxer.network.refreshEndpoint()

        var readiness: Result<Bool, MinimuxerError> = .failure(.notStarted("Minimuxer probe pending"))
        var activePort = minimuxer.gateway.servicePort
        var attemptedEMProxy = false

        for (index, candidatePort) in candidatePorts.enumerated() {
            if validatedPairing.protocolKind == .rppairing {
                minimuxer.gateway.setPort(candidatePort, for: .rppairing)
                if index > 0 {
                    await minimuxer.network.refreshEndpoint()
                }
            }
            activePort = minimuxer.gateway.servicePort
            readiness = await minimuxer.core.isReady(withNetworkCheck: true, withDDIMountCheck: false)

            if case .failure(let error) = readiness, Self.shouldRetryEndpoint(error) {
                attemptedEMProxy = true
                if let initialDiag = await minimuxer.network.lastLocalVPNProbeDiagnostic {
                    await recordDiagnostic(
                        succeeded: false,
                        summary: "Local VPN probe (initial): \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: activePort, bonjourPort: bonjourPort, detail: initialDiag.redactedSummary))"
                    )
                }
                if !emproxyStarted {
                    minimuxer.emproxy.setHandshakeClient(host: MinimuxerConstants.defaultLoopbackPeerIp, port: activePort, enabled: true)
                    do {
                        try await minimuxer.emproxy.start()
                        emproxyStarted = true
                    } catch {
                        // A failed bind or crypto initialization is not a successful start.
                        emproxyStarted = false
                        await recordDiagnostic(
                            succeeded: false,
                            summary: "EMProxy start failed: \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: activePort, bonjourPort: bonjourPort, detail: error.localizedDescription))"
                        )
                    }
                } else {
                    minimuxer.emproxy.setHandshakeClient(host: MinimuxerConstants.defaultLoopbackPeerIp, port: activePort, enabled: true)
                    await minimuxer.emproxy.retryHandshake()
                }
                await minimuxer.network.refreshEndpoint()
                readiness = await minimuxer.core.isReady(withNetworkCheck: true, withDDIMountCheck: false)
            }

            if case .success = readiness {
                break
            }
            if case .failure(let err) = readiness, !Self.shouldRetryEndpoint(err) {
                break
            }
        }

        if case .failure(let err) = readiness {
            scanSessionVerified = false
            let phase = attemptedEMProxy ? "after EMProxy" : "final"
            let probeDiag = await minimuxer.network.lastLocalVPNProbeDiagnostic
            let probeDetail = probeDiag?.redactedSummary ?? err.description
            await recordDiagnostic(
                succeeded: false,
                summary: "Local VPN probe (\(phase)): \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: activePort, bonjourPort: bonjourPort, candidates: candidatePorts, detail: probeDetail))"
            )
            throw Self.connectionError(err, probeDiagnostic: probeDiag)
        }

        if attemptedEMProxy, let recoveredDiag = await minimuxer.network.lastLocalVPNProbeDiagnostic {
            await recordDiagnostic(
                succeeded: true,
                summary: "Local VPN probe (recovered via EMProxy): \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: activePort, bonjourPort: bonjourPort, detail: recoveredDiag.redactedSummary))"
            )
        }

        let udid = try await verifyAuthenticatedDeviceUDID(using: minimuxer)
        await recordDiagnostic(
            succeeded: true,
            summary: "Device connection ready: \(Self.formatConnectionDiagnostic(protocolKind: validatedPairing.protocolKind, port: activePort, bonjourPort: bonjourPort, candidates: candidatePorts, detail: "id=\(validatedPairing.identifierPrefix)"))"
        )
        scanSessionVerified = true
        return udid
        #else
        throw LocalDeviceError.deviceNotReady("Minimuxer is only available on iOS")
        #endif
    }

    #if canImport(Minimuxer)
    private func verifyAuthenticatedDeviceUDID(using minimuxer: Minimuxer) async throws -> String {
        guard let udid = try await minimuxer.core.fetchUDID(), !udid.isEmpty else {
            throw LocalDeviceError.udidUnavailable
        }
        // Query the authenticated device service rather than trusting only the synthetic muxer list.
        let actualUDID = try await minimuxer.gateway.getLockdownValue(key: "UniqueDeviceID")
        guard let actualUDID, Self.udidsMatch(actualUDID, udid) else {
            throw LocalDeviceError.pairingInvalid("Device identity mismatch")
        }
        return actualUDID.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    #endif

    public nonisolated static func mapConnectionError(
        kind: LocalDeviceConnectionFailureKind,
        rawDescription: String,
        probe: LocalVPNProbeSnapshot? = nil
    ) -> LocalDeviceError {
        switch kind {
        case .noConnection:
            return .networkUnavailable(rawDescription)
        case .noVPN:
            return .vpnDisconnected(rawDescription)
        case .noDevice, .notReachable, .connect:
            if probe?.isCellularLocalServiceRefused == true {
                return .cellularLocalServiceUnavailable
            }
            return .endpointUnavailable(rawDescription)
        case .invalidVPN, .muxerNotListening:
            return .endpointUnavailable(rawDescription)
        case .invalidPairing, .pairingNotLoaded:
            return .pairingInvalid(rawDescription)
        case .other:
            return .deviceNotReady(rawDescription)
        }
    }

    #if canImport(Minimuxer)
    private nonisolated static func shouldRetryEndpoint(_ error: MinimuxerError) -> Bool {
        switch error {
        case .noDevice, .notReachable, .invalidVPN, .connect: true
        default: false
        }
    }

    private nonisolated static func connectionError(
        _ error: MinimuxerError,
        probeDiagnostic: LocalVPNProbeDiagnostic? = nil
    ) -> LocalDeviceError {
        let kind: LocalDeviceConnectionFailureKind
        switch error {
        case .noConnection: kind = .noConnection
        case .noVPN: kind = .noVPN
        case .noDevice: kind = .noDevice
        case .notReachable: kind = .notReachable
        case .invalidVPN: kind = .invalidVPN
        case .connect: kind = .connect
        case .muxerNotListening: kind = .muxerNotListening
        case .invalidPairing: kind = .invalidPairing
        case .pairingNotLoaded: kind = .pairingNotLoaded
        default: kind = .other
        }
        let snapshot = probeDiagnostic.map {
            LocalVPNProbeSnapshot(
                usesCellular: $0.usesCellular,
                usesWifi: $0.usesWifi,
                usesWired: $0.usesWired,
                hasIPv4UTun: $0.hasIPv4UTun,
                probeErrnoCodes: $0.probeErrnoCodes
            )
        }
        return mapConnectionError(kind: kind, rawDescription: error.description, probe: snapshot)
    }
    #endif

    public func readInstalledApplications(documentsDirectory: URL, profileBundleIDs: Set<String> = []) async throws -> [InstalledApplication] {
        #if canImport(Minimuxer)
        _ = try await ensureConnected(documentsDirectory: documentsDirectory)
        let minimuxer = Minimuxer.shared()
        let inventory = try Self.parseInstalledApplications(try await minimuxer.core.fetchInstalledApplicationMetadata())
        return try await Self.confirmNestedExtensions(in: inventory, profileBundleIDs: profileBundleIDs) { id in
            try await minimuxer.gateway.probeInstalledContainer(bundleID: id)
        }
        #else
        throw LocalDeviceError.inventoryUnavailable
        #endif
    }

    /// InstallationProxy may omit extension records (including iOS keyboard plugins).
    /// Resolve only descendant profile IDs of an installed host, then independently require
    /// a successful House Arrest VendContainer lookup. No container files are read.
    public nonisolated static func confirmNestedExtensions(
        in inventory: [InstalledApplication],
        profileBundleIDs: Set<String>,
        probe: @Sendable (String) async throws -> Bool
    ) async throws -> [InstalledApplication] {
        let mainIDs = Set(inventory.map(\.bundleID))
        let knownExtensions = Set(inventory.flatMap(\.extensions))
        var extensionsByParent: [String: Set<String>] = [:]
        for id in profileBundleIDs.subtracting(mainIDs).subtracting(knownExtensions).sorted() {
            guard let parent = mainIDs.filter({ id.hasPrefix($0 + ".") }).max(by: { $0.count < $1.count }) else { continue }
            if try await probe(id) { extensionsByParent[parent, default: []].insert(id) }
        }
        return inventory.map { app in
            InstalledApplication(bundleID: app.bundleID, displayName: app.displayName,
                version: app.version, buildNumber: app.buildNumber,
                extensions: app.extensions.union(extensionsByParent[app.bundleID] ?? []))
        }
    }

    public nonisolated static func matchingProfileIDs(
        _ profiles: [InstalledProfileSnapshot], teamID: String,
        certificateSHA256: String, deviceUDID: String
    ) -> Set<String> {
        Set(profiles.filter {
            $0.teamID == teamID && Self.containsNormalizedUDID($0.deviceUDIDs, matching: deviceUDID)
                && $0.certificateSHA256s.contains(certificateSHA256.lowercased())
        }.map(\.bundleID))
    }

    /// A malformed response is a failed scan, never an empty successful result.
    public nonisolated static func parseInstalledApplications(_ records: [Data]) throws -> [InstalledApplication] {
        let metadata: [[String: Any]] = try records.map { data in
            guard let record = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
                  let id = record["CFBundleIdentifier"] as? String, !id.isEmpty else {
                throw LocalDeviceError.inventoryUnavailable
            }
            return record
        }
        func isPlaceholder(_ record: [String: Any]) -> Bool {
            record["IsPlaceholder"] as? Bool == true || record["IsDemotedApp"] as? Bool == true
        }
        func isExtension(_ record: [String: Any]) -> Bool {
            (record["CFBundlePackageType"] as? String == "XPC!")
                || (record["Path"] as? String)?.hasSuffix(".appex") == true
                || record["NSExtension"] != nil
        }
        let mains = metadata.filter { !isPlaceholder($0) && !isExtension($0) }
        return mains.compactMap { record in
            guard let id = record["CFBundleIdentifier"] as? String else { return nil }
            var extensions = Set<String>()
            // MobileInstallation reports installed plugins in the host's own metadata.
            if let plugins = record["PlugInKitPlugins"] as? [String: Any] {
                for (key, value) in plugins {
                    guard let plugin = value as? [String: Any], !isPlaceholder(plugin) else { continue }
                    let pluginID = plugin["CFBundleIdentifier"] as? String ?? plugin["BundleIdentifier"] as? String ?? key
                    if pluginID.hasPrefix(id + ".") { extensions.insert(pluginID) }
                }
            } else if let plugins = record["PlugInKitPlugins"] as? [[String: Any]] {
                for plugin in plugins where !isPlaceholder(plugin) {
                    if let pluginID = (plugin["CFBundleIdentifier"] ?? plugin["BundleIdentifier"]) as? String,
                       pluginID.hasPrefix(id + ".") { extensions.insert(pluginID) }
                }
            }
            // Some services return a plugin record separately. Require its actual parent bundle path.
            if let path = record["Path"] as? String {
                for plugin in metadata where isExtension(plugin) && !isPlaceholder(plugin) {
                    if let pluginPath = plugin["Path"] as? String,
                       pluginPath.hasPrefix(path + "/PlugIns/"),
                       let pluginID = plugin["CFBundleIdentifier"] as? String {
                        extensions.insert(pluginID)
                    }
                }
            }
            let name = [record["CFBundleDisplayName"], record["CFBundleName"]]
                .compactMap { ($0 as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty }
            return InstalledApplication(bundleID: id, displayName: name,
                version: record["CFBundleShortVersionString"] as? String ?? "",
                buildNumber: record["CFBundleVersion"] as? String ?? "", extensions: extensions)
        }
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
        installedApps: [InstalledApplication],
        teamID: String,
        certificateSHA256: String,
        deviceUDID: String,
        selfBundleID: String?,
        customAppNames: [String: String] = [:]
    ) -> [ManagedAppTarget] {
        let certHash = certificateSHA256.lowercased()
        let now = Date()
        let matching = profiles.filter { profile in
            profile.teamID == teamID
                && Self.containsNormalizedUDID(profile.deviceUDIDs, matching: deviceUDID)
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

        // Presence and parentage are proven by installation_proxy, never by profile IDs alone.
        let installedByID = Dictionary(installedApps.map { ($0.bundleID, $0) }, uniquingKeysWith: { first, _ in first })
        let extensionIDs = Set(installedApps.flatMap(\.extensions))
        return installedByID.values.sorted { $0.bundleID < $1.bundleID }.compactMap { app in
            let mainID = app.bundleID
            guard let mainProfile = latestByBundleID[mainID], !extensionIDs.contains(mainID) else { return nil }
            let isSelf = mainID == selfBundleID
            let extensions = app.extensions.sorted().compactMap { id -> ManagedExtensionTarget? in
                guard let profile = latestByBundleID[id] else { return nil }
                return ManagedExtensionTarget(
                    bundleID: id, displayName: customAppNames[id] ?? id,
                    profileExpiration: profile.expirationDate
                )
            }
            return ManagedAppTarget(
                bundleID: mainID, teamID: teamID,
                displayName: customAppNames[mainID] ?? app.displayName ?? mainID,
                version: app.version, buildNumber: app.buildNumber,
                profileExpiration: mainProfile.expirationDate, extensions: extensions, isSelfApp: isSelf
            )
        }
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
