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
}

/// Executes strict profile-only renewal: validates active original identity, Team, certificate,
/// entitlements, downloads profiles, installs extensions-first then main app, and verifies
/// actual on-device profile bytes via readback.
public actor ProfileRenewalEngine {
    private let authCoordinator: AppleAuthCoordinator
    private let deviceManager: LocalDeviceManager
    private let diagnosticLog: DiagnosticLog

    public init(
        authCoordinator: AppleAuthCoordinator,
        deviceManager: LocalDeviceManager,
        diagnosticLog: DiagnosticLog
    ) {
        self.authCoordinator = authCoordinator
        self.deviceManager = deviceManager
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
        onProgress: (@Sendable (String) -> Void)? = nil
    ) async throws -> AppRenewalReport {
        let confirmedUDID = try await deviceManager.ensureConnected(documentsDirectory: documentsDirectory)
        guard confirmedUDID == deviceUDID else { throw LocalDeviceError.unverifiedTarget }
        let profileIDs = LocalDeviceManager.matchingProfileIDs(installedProfiles, teamID: target.teamID,
            certificateSHA256: identity.certificateSHA256, deviceUDID: deviceUDID)
        let inventory = try await deviceManager.readInstalledApplications(documentsDirectory: documentsDirectory, profileBundleIDs: profileIDs)
        guard let installed = inventory.first(where: { $0.bundleID == target.bundleID }),
              Set(target.extensions.map(\.bundleID)) == installed.extensions.intersection(profileIDs) else {
            throw LocalDeviceError.unverifiedTarget
        }
        onProgress?(CoreL10n.tr("正在核验签名身份…", "Verifying signing identity…"))
        guard let team = snapshot.teams.first(where: { $0.identifier == target.teamID }) else {
            throw RenewalError.certificateNotOnPortal
        }
        guard let cert = snapshot.certificates.first(where: { cert in
            guard let data = cert.data else { return false }
            let hash = LocalDeviceManager.certificateSHA256Hex(data)
            return hash == identity.certificateSHA256.lowercased()
        }) else {
            throw RenewalError.certificateNotOnPortal
        }
        guard snapshot.devices.contains(where: { $0.identifier == deviceUDID }) else {
            throw RenewalError.deviceNotRegistered(deviceUDID)
        }

        // Order: extensions first, main app last.
        let orderedBundleIDs = target.extensions.map(\.bundleID) + [target.bundleID]
        var downloadedByID: [String: InstalledProfileSnapshot] = [:]

        // Phase A: Download and pre-validate ALL component profiles before any device write.
        onProgress?(CoreL10n.tr("正在申请描述文件…", "Requesting provisioning profiles…"))
        for bundleID in orderedBundleIDs {
            guard let appID = snapshot.appIDs.first(where: { $0.bundleIdentifier == bundleID }) else {
                throw RenewalError.appIDNotFound(bundleID)
            }
            let baseline = installedProfiles
                .filter { $0.bundleID == bundleID && $0.teamID == target.teamID }
                .max(by: { $0.expirationDate < $1.expirationDate })

            let profile = try await authCoordinator.downloadOrUpdateProfile(
                for: appID,
                team: team,
                certificateID: cert.id ?? "",
                deviceIDs: [deviceUDID],
                session: authSession.session
            )
            let parsed = try LocalDeviceManager.parseProfile(data: profile.data)
            guard parsed.teamID == target.teamID,
                  parsed.bundleID == bundleID,
                  parsed.deviceUDIDs.contains(deviceUDID),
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
        let latestInventory = try await deviceManager.readInstalledApplications(documentsDirectory: documentsDirectory, profileBundleIDs: profileIDs)
        guard let current = latestInventory.first(where: { $0.bundleID == target.bundleID }),
              current.extensions == installed.extensions else { throw LocalDeviceError.unverifiedTarget }

        // Phase B: Install on device (extensions first, main app last) and track per-component outcome.
        onProgress?(CoreL10n.tr("正在安装描述文件…", "Installing provisioning profiles…"))
        var outcomes: [RenewalComponentOutcome] = []
        for bundleID in orderedBundleIDs {
            guard let parsed = downloadedByID[bundleID] else { continue }
            do {
                try await deviceManager.installProfile(parsed.rawData, documentsDirectory: documentsDirectory)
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
        let verifiedProfiles = try await deviceManager.readInstalledProfiles(documentsDirectory: documentsDirectory)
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
        onProgress: (@Sendable (String) -> Void)? = nil
    ) async -> [AppRenewalReport] {
        var reports: [AppRenewalReport] = []
        for target in targets {
            do {
                let report = try await renewApp(
                    target,
                    authSession: authSession,
                    snapshot: snapshot,
                    identity: identity,
                    deviceUDID: deviceUDID,
                    installedProfiles: installedProfiles,
                    documentsDirectory: documentsDirectory,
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
