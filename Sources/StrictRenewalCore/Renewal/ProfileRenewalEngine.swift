import Foundation
import SideSign

public enum RenewalError: Error, LocalizedError, Equatable, Sendable {
    case certificateNotOnPortal
    case deviceNotRegistered(String)
    case appIDNotFound(String)
    case entitlementMismatch(String)
    case expiredOrNotExtended(String)
    case readbackVerificationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .certificateNotOnPortal: CoreL10n.tr("开发者账号清单中未找到当前原开发证书，已停止（禁止自动创建或替换证书）。", "Existing development certificate not found on Developer Portal; stopped (creating or replacing certificates is disabled).")
        case .deviceNotRegistered(let udid): CoreL10n.tr("当前设备 UDID (\(udid)) 未在开发者账号中注册。", "Device UDID (\(udid)) is not registered on Developer Portal.")
        case .appIDNotFound(let id): CoreL10n.tr("开发者账号中未找到 App ID：\(id)", "App ID not found on Developer Portal: \(id)")
        case .entitlementMismatch(let id): CoreL10n.tr("新描述文件权限与现有基线不一致（\(id)），已中止安装以保护原数据。", "New profile entitlements mismatch baseline (\(id)); installation aborted to protect existing data.")
        case .expiredOrNotExtended(let id): CoreL10n.tr("新描述文件有效期无效或未处于有效期内（\(id)）。", "New provisioning profile has invalid or unextended expiration (\(id)).")
        case .readbackVerificationFailed(let id): CoreL10n.tr("设备回读未确认新描述文件已生效（\(id)）。", "Device readback did not confirm the renewed profile (\(id)).")
        }
    }
}

public struct RenewalFailureDetail: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(mainBundleID)::\(bundleID)" }
    public let mainBundleID: String
    public let appDisplayName: String
    public let bundleID: String
    public let errorMessage: String

    public init(mainBundleID: String, appDisplayName: String, bundleID: String, errorMessage: String) {
        self.mainBundleID = mainBundleID
        self.appDisplayName = appDisplayName
        self.bundleID = bundleID
        self.errorMessage = errorMessage
    }
}

public struct AppRenewalReport: Codable, Equatable, Sendable, Identifiable {
    public var id: String { mainBundleID }
    public let mainBundleID: String
    public let displayName: String
    public let components: [RenewalComponentOutcome]

    public init(mainBundleID: String, displayName: String, components: [RenewalComponentOutcome]) {
        self.mainBundleID = mainBundleID
        self.displayName = displayName
        self.components = components
    }

    public var allSucceeded: Bool {
        !components.isEmpty && components.allSatisfy(\.succeeded)
    }

    public var failedComponents: [RenewalComponentOutcome] {
        components.filter { !$0.succeeded }
    }

    /// Returns only failed component details across renewal reports for UI troubleshooting.
    /// Succeeded components are omitted because updated expiration dates are already shown
    /// in the Managed Apps list.
    public static func failureDetails(from reports: [AppRenewalReport]) -> [RenewalFailureDetail] {
        reports.flatMap { report in
            report.failedComponents.map { comp in
                let trimmed = comp.errorMessage?.trimmingCharacters(in: .whitespacesAndNewlines)
                let message = (trimmed?.isEmpty == false) ? trimmed! : CoreL10n.tr("续签失败", "Renewal failed")
                return RenewalFailureDetail(
                    mainBundleID: report.mainBundleID,
                    appDisplayName: report.displayName,
                    bundleID: comp.bundleID,
                    errorMessage: message
                )
            }
        }
    }
}

/// Narrow Developer Portal interface used by `ProfileRenewalEngine`.
/// Deliberately omits certificate creation and revocation APIs.
protocol RenewalPortalClient: Sendable {
    func fetchDeveloperSnapshot(authSession: AuthSession, teamID: String?) async throws -> DeveloperPortalSnapshot
    func registerDevice(
        name: String,
        identifier: String,
        type: DeviceType,
        team: Team,
        session: Session
    ) async throws -> DeviceRegistrationOutcome
    func downloadOrUpdateProfile(
        for appID: AppID,
        team: Team,
        certificateID: String,
        deviceIDs: [String],
        session: Session
    ) async throws -> ProvisioningProfile
}

protocol RenewalDeviceClient: Sendable {
    func ensureConnected(documentsDirectory: URL) async throws -> String
    func readInstalledApplications(documentsDirectory: URL, profileBundleIDs: Set<String>) async throws -> [InstalledApplication]
    func installProfile(_ data: Data, documentsDirectory: URL) async throws
    func readInstalledProfiles(documentsDirectory: URL) async throws -> [InstalledProfileSnapshot]
}

extension AppleAuthCoordinator: RenewalPortalClient {}
extension LocalDeviceManager: RenewalDeviceClient {}

/// Executes strict profile-only renewal: validates active original identity, Team, certificate,
/// entitlements, downloads profiles, installs extensions-first then main app, and verifies
/// actual on-device profile bytes via readback.
public actor ProfileRenewalEngine {
    private let portalClient: any RenewalPortalClient
    private let deviceClient: any RenewalDeviceClient
    private let diagnosticLog: DiagnosticLog

    public init(
        authCoordinator: AppleAuthCoordinator,
        deviceManager: LocalDeviceManager,
        diagnosticLog: DiagnosticLog
    ) {
        self.portalClient = authCoordinator
        self.deviceClient = deviceManager
        self.diagnosticLog = diagnosticLog
    }

    init(
        portalClient: any RenewalPortalClient,
        deviceClient: any RenewalDeviceClient,
        diagnosticLog: DiagnosticLog
    ) {
        self.portalClient = portalClient
        self.deviceClient = deviceClient
        self.diagnosticLog = diagnosticLog
    }

    public func renewApp(
        _ target: ManagedAppTarget,
        authSession: AuthSession,
        snapshot: DeveloperPortalSnapshot,
        identity: LoadedSigningIdentity,
        deviceUDID: String,
        installedProfiles: [InstalledProfileSnapshot],
        documentsDirectory: URL,
        snapshotAlreadyRefreshed: Bool = false,
        onProgress: (@Sendable (String) -> Void)? = nil
    ) async throws -> AppRenewalReport {
        let confirmedUDID = try await deviceClient.ensureConnected(documentsDirectory: documentsDirectory)
        guard LocalDeviceManager.udidsMatch(confirmedUDID, deviceUDID) else { throw LocalDeviceError.unverifiedTarget }
        let effectiveDeviceUDID = confirmedUDID.trimmingCharacters(in: .whitespacesAndNewlines)
        let profileIDs = LocalDeviceManager.matchingProfileIDs(installedProfiles, teamID: target.teamID,
            certificateSHA256: identity.certificateSHA256, deviceUDID: effectiveDeviceUDID)
        let inventory = try await deviceClient.readInstalledApplications(documentsDirectory: documentsDirectory, profileBundleIDs: profileIDs)
        guard let installed = inventory.first(where: { $0.bundleID == target.bundleID }),
              Set(target.extensions.map(\.bundleID)) == installed.extensions.intersection(profileIDs) else {
            throw LocalDeviceError.unverifiedTarget
        }
        onProgress?(CoreL10n.tr("正在核验签名身份…", "Verifying signing identity…"))

        let activeSnapshot: DeveloperPortalSnapshot
        let snapshotMatchesTeam = snapshot.selectedTeam?.identifier == target.teamID
        if !snapshotAlreadyRefreshed || !snapshotMatchesTeam {
            onProgress?(CoreL10n.tr("正在同步 Apple 开发者账号资源…", "Syncing Apple Developer Portal resources…"))
            activeSnapshot = try await portalClient.fetchDeveloperSnapshot(authSession: authSession, teamID: target.teamID)
        } else {
            activeSnapshot = snapshot
        }

        guard let team = activeSnapshot.teams.first(where: { $0.identifier == target.teamID }) else {
            throw RenewalError.certificateNotOnPortal
        }
        guard let cert = activeSnapshot.certificates.first(where: { cert in
            guard let data = cert.data else { return false }
            let hash = LocalDeviceManager.certificateSHA256Hex(data)
            return hash == identity.certificateSHA256.lowercased()
        }) else {
            throw RenewalError.certificateNotOnPortal
        }

        let deviceMatchedInPortal = activeSnapshot.devices.contains {
            LocalDeviceManager.udidsMatch($0.identifier, effectiveDeviceUDID)
        }
        let targetUDIDFeature = LocalDeviceManager.redactedUDIDFeature(effectiveDeviceUDID)
        let portalDeviceFeatures = activeSnapshot.devices.prefix(10).map { device in
            "\(LocalDeviceManager.redactedUDIDFeature(device.identifier))[type=\(device.type.displayName)]"
        }.joined(separator: ",")
        let portalTruncated = activeSnapshot.devices.count > 10 ? ",…(+\(activeSnapshot.devices.count - 10))" : ""
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: true,
            summary: "Renewal preflight: bundleID=\(target.bundleID) teamID=\(team.identifier) teamType=\(team.type.displayName) certsCount=\(activeSnapshot.certificates.count) devicesCount=\(activeSnapshot.devices.count) deviceUDIDPrefix=\(targetUDIDFeature) matchedInPortal=\(deviceMatchedInPortal) portalDevices=[\(portalDeviceFeatures)\(portalTruncated)]"
        ))

        if !deviceMatchedInPortal {
            onProgress?(CoreL10n.tr("正在向开发者账号注册当前设备…", "Registering current device on Developer Portal…"))
            let deviceName = "iPhone \(LocalDeviceManager.normalizeUDID(effectiveDeviceUDID).prefix(8))"
            do {
                let outcome = try await portalClient.registerDevice(
                    name: deviceName,
                    identifier: effectiveDeviceUDID,
                    type: .iPhone,
                    team: team,
                    session: authSession.session
                )
                let outcomeSummary: String
                switch outcome {
                case .registered(let deviceID, let identifier):
                    outcomeSummary = "registered(deviceID=\(deviceID ?? "nil"),udid=\(LocalDeviceManager.redactedUDIDFeature(identifier)))"
                case .alreadyRegistered:
                    outcomeSummary = "alreadyRegistered(code=35)"
                }
                await diagnosticLog.record(RedactedDiagnosticEvent(
                    stage: .profileCheck,
                    succeeded: true,
                    summary: "Renewal registerDevice result: teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(targetUDIDFeature) outcome=\(outcomeSummary)"
                ))
            } catch {
                if AppleAuthCoordinator.deviceAlreadyRegisteredMessage(for: error) != nil {
                    await diagnosticLog.record(RedactedDiagnosticEvent(
                        stage: .profileCheck,
                        succeeded: true,
                        appleErrorCode: DeveloperPortalResultCodes.deviceAlreadyRegistered,
                        summary: "Renewal registerDevice result: teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(targetUDIDFeature) outcome=alreadyRegistered(code=35)"
                    ))
                } else {
                    await diagnosticLog.record(RedactedDiagnosticEvent(
                        stage: .profileCheck,
                        succeeded: false,
                        summary: "Renewal registerDevice failed: teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(targetUDIDFeature) error=\(error.localizedDescription)"
                    ))
                    throw error
                }
            }
        }

        // Order: extensions first, main app last.
        let orderedBundleIDs = target.extensions.map(\.bundleID) + [target.bundleID]
        var downloadedByID: [String: InstalledProfileSnapshot] = [:]

        // Phase A: Download and pre-validate ALL component profiles before any device write.
        onProgress?(CoreL10n.tr("正在申请描述文件…", "Requesting provisioning profiles…"))
        for bundleID in orderedBundleIDs {
            guard let appID = activeSnapshot.appIDs.first(where: { $0.bundleIdentifier == bundleID }) else {
                throw RenewalError.appIDNotFound(bundleID)
            }
            let baseline = installedProfiles
                .filter { $0.bundleID == bundleID && $0.teamID == target.teamID }
                .max(by: { $0.expirationDate < $1.expirationDate })

            let profile = try await portalClient.downloadOrUpdateProfile(
                for: appID,
                team: team,
                certificateID: cert.identifier ?? "",
                deviceIDs: [effectiveDeviceUDID],
                session: authSession.session
            )
            let parsed = try LocalDeviceManager.parseProfile(data: profile.data)
            guard LocalDeviceManager.containsNormalizedUDID(parsed.deviceUDIDs, matching: effectiveDeviceUDID) else {
                let parsedDevices = parsed.deviceUDIDs.prefix(10).map { LocalDeviceManager.redactedUDIDFeature($0) }.joined(separator: ",")
                await diagnosticLog.record(RedactedDiagnosticEvent(
                    stage: .profileCheck,
                    succeeded: false,
                    summary: "Downloaded profile missing device UDID: bundleID=\(bundleID) teamID=\(team.identifier) deviceUDIDPrefix=\(targetUDIDFeature) profileDevicesCount=\(parsed.deviceUDIDs.count) profileDevices=[\(parsedDevices)]"
                ))
                throw RenewalError.deviceNotRegistered(effectiveDeviceUDID)
            }
            guard parsed.teamID == target.teamID,
                  parsed.bundleID == bundleID,
                  parsed.certificateSHA256s.contains(identity.certificateSHA256.lowercased()),
                  parsed.expirationDate > Date() else {
                throw RenewalError.expiredOrNotExtended(bundleID)
            }
            if let baseline {
                guard parsed.keychainAccessGroups == baseline.keychainAccessGroups,
                      parsed.applicationGroups == baseline.applicationGroups else {
                    throw RenewalError.entitlementMismatch(bundleID)
                }
            }
            downloadedByID[bundleID] = parsed
        }

        // Revalidate after network requests, before the first device write.
        let latestInventory = try await deviceClient.readInstalledApplications(documentsDirectory: documentsDirectory, profileBundleIDs: profileIDs)
        guard let current = latestInventory.first(where: { $0.bundleID == target.bundleID }),
              current.extensions == installed.extensions else { throw LocalDeviceError.unverifiedTarget }

        // Phase B: Install on device (extensions first, main app last) and track per-component outcome.
        onProgress?(CoreL10n.tr("正在安装描述文件…", "Installing provisioning profiles…"))
        var outcomes: [RenewalComponentOutcome] = []
        for bundleID in orderedBundleIDs {
            guard let parsed = downloadedByID[bundleID] else { continue }
            do {
                try await deviceClient.installProfile(parsed.rawData, documentsDirectory: documentsDirectory)
                outcomes.append(RenewalComponentOutcome(bundleID: bundleID, succeeded: true, newExpiration: parsed.expirationDate))
            } catch {
                outcomes.append(RenewalComponentOutcome(bundleID: bundleID, succeeded: false, errorMessage: error.localizedDescription))
                await diagnosticLog.record(RedactedDiagnosticEvent(
                    stage: .profileCheck,
                    succeeded: false,
                    summary: "Profile install failed for \(bundleID): \(error.localizedDescription)"
                ))
                return AppRenewalReport(mainBundleID: target.bundleID, displayName: target.displayName, components: outcomes)
            }
        }

        // Phase C: Read back from device to confirm actual effective bytes & expiration.
        onProgress?(CoreL10n.tr("正在验证实际有效期…", "Verifying actual expiration…"))
        let verifiedProfiles = try await deviceClient.readInstalledProfiles(documentsDirectory: documentsDirectory)
        var verifiedOutcomes: [RenewalComponentOutcome] = []
        for outcome in outcomes {
            guard let expected = downloadedByID[outcome.bundleID] else { continue }
            if let onDevice = verifiedProfiles.first(where: { $0.uuid == expected.uuid && $0.rawData == expected.rawData }) {
                verifiedOutcomes.append(RenewalComponentOutcome(bundleID: outcome.bundleID, succeeded: true, newExpiration: onDevice.expirationDate))
            } else {
                verifiedOutcomes.append(RenewalComponentOutcome(bundleID: outcome.bundleID, succeeded: false, errorMessage: RenewalError.readbackVerificationFailed(outcome.bundleID).localizedDescription))
            }
        }

        let report = AppRenewalReport(mainBundleID: target.bundleID, displayName: target.displayName, components: verifiedOutcomes)
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: report.allSucceeded,
            summary: "Renewal \(report.allSucceeded ? "verified" : "partial") for \(target.bundleID)"
        ))
        return report
    }

    public func renewAll(
        _ targets: [ManagedAppTarget],
        authSession: AuthSession,
        snapshot: DeveloperPortalSnapshot,
        identity: LoadedSigningIdentity,
        deviceUDID: String,
        installedProfiles: [InstalledProfileSnapshot],
        documentsDirectory: URL,
        snapshotAlreadyRefreshed: Bool = false,
        onProgress: (@Sendable (String) -> Void)? = nil
    ) async -> [AppRenewalReport] {
        var reports: [AppRenewalReport] = []
        var refreshedByTeam: [String: DeveloperPortalSnapshot] = [:]
        if snapshotAlreadyRefreshed, let selectedID = snapshot.selectedTeam?.identifier {
            refreshedByTeam[selectedID] = snapshot
        }

        for target in targets {
            do {
                let targetSnapshot: DeveloperPortalSnapshot
                if let cached = refreshedByTeam[target.teamID] {
                    targetSnapshot = cached
                } else {
                    onProgress?("\(target.displayName)：\(CoreL10n.tr("正在同步 Apple 开发者账号资源…", "Syncing Apple Developer Portal resources…"))")
                    let fresh = try await portalClient.fetchDeveloperSnapshot(authSession: authSession, teamID: target.teamID)
                    refreshedByTeam[target.teamID] = fresh
                    targetSnapshot = fresh
                }

                let report = try await renewApp(
                    target,
                    authSession: authSession,
                    snapshot: targetSnapshot,
                    identity: identity,
                    deviceUDID: deviceUDID,
                    installedProfiles: installedProfiles,
                    documentsDirectory: documentsDirectory,
                    snapshotAlreadyRefreshed: true,
                    onProgress: { stage in
                        onProgress?("\(target.displayName)：\(stage)")
                    }
                )
                reports.append(report)
            } catch {
                reports.append(AppRenewalReport(
                    mainBundleID: target.bundleID,
                    displayName: target.displayName,
                    components: [RenewalComponentOutcome(bundleID: target.bundleID, succeeded: false, errorMessage: error.localizedDescription)]
                ))
            }
        }
        return reports
    }
}
