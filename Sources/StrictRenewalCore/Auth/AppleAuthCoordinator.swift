import AnisetteKit
import Foundation
import SideSign

public struct DeveloperPortalSnapshot: Sendable {
    public let account: Account
    public let teams: [Team]
    public let selectedTeam: Team?
    public let certificates: [X509Certificate]
    public let devices: [Device]
    public let appIDs: [AppID]
    public let profiles: [ListedProvisioningProfile]

    public init(
        account: Account,
        teams: [Team],
        selectedTeam: Team? = nil,
        certificates: [X509Certificate],
        devices: [Device],
        appIDs: [AppID],
        profiles: [ListedProvisioningProfile]
    ) {
        self.account = account
        self.teams = teams
        self.selectedTeam = selectedTeam ?? teams.first
        self.certificates = certificates
        self.devices = devices
        self.appIDs = appIDs
        self.profiles = profiles
    }
}

public enum DeviceRegistrationOutcome: Equatable, Sendable {
    case registered(deviceID: String?, identifier: String)
    case alreadyRegistered(detail: String)
}

public enum AuthCoordinatorError: Error, LocalizedError, Equatable, Sendable {
    case invalidConfiguration(String)
    case anisetteSyncFailed(String)
    case authenticationFailed(String)
    case sessionNotFound
    case sessionStorageFailed(OSStatus)
    case missingExistingCertificate
    case teamNotFound(String)

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let detail): CoreL10n.tr("认证配置无效：\(detail)", "Invalid authentication configuration: \(detail)")
        case .anisetteSyncFailed(let detail): CoreL10n.tr("Anisette V3 初始化失败：\(detail)", "Anisette V3 initialization failed: \(detail)")
        case .authenticationFailed(let detail): CoreL10n.tr("Apple Account 认证失败：\(detail)", "Apple Account authentication failed: \(detail)")
        case .sessionNotFound: CoreL10n.tr("本机未保存有效的 Apple Account 会话。", "No valid Apple Account session saved locally.")
        case .sessionStorageFailed(let status): CoreL10n.tr("会话钥匙串读写失败（OSStatus: \(status)）。", "Session Keychain access failed (OSStatus: \(status)).")
        case .missingExistingCertificate: CoreL10n.tr("服务器未找到匹配的现有开发证书；已停止（禁止自动创建或替换证书）。", "No matching existing development certificate found on portal; stopped (creating or replacing certificates is disabled).")
        case .teamNotFound(let teamID): CoreL10n.tr("开发者账号中未找到目标 Team（\(teamID)）。", "Target developer team (\(teamID)) was not found on this Apple Account.")
        }
    }
}

/// Coordinates strict Anisette V3 client_info sync, HTTP/1.1 WebSocket provisioning,
/// Apple Account authentication, Keychain session persistence, and Developer Portal reads
/// without mutating signing identities or certificates.
public actor AppleAuthCoordinator {
    public static let xcodeVersion = "26.0"

    public let anisetteProvider: HTTP11AnisetteV3Provider
    public let diagnosticLog: DiagnosticLog
    private let sessionStore: LocalKeychainBlobStore
    private let provisioningDirectory: URL

    private static let authSessionAccount = "strictRenewal.authSession.v1"
    private static let adiBlobAccount = "strictRenewal.anisetteAdiPb.v1"
    private static let deviceIdentifierAccount = "strictRenewal.anisetteDeviceID.v1"
    private static let clientInfoCacheAccount = "strictRenewal.v3ClientInfo.v1"

    private struct CachedV3ClientInfo: Codable {
        let info: V3ClientInfo
        let cachedAt: Date
    }

    public init(
        serverURL: URL,
        keychainService: String = "com.strictrenewal.auth",
        accessGroup: String? = nil,
        provisioningDirectory: URL? = nil,
        diagnosticLog: DiagnosticLog = DiagnosticLog()
    ) throws {
        self.anisetteProvider = try HTTP11AnisetteV3Provider(serverURL: serverURL)
        self.sessionStore = LocalKeychainBlobStore(service: keychainService, accessGroup: accessGroup)
        self.provisioningDirectory = provisioningDirectory ?? FileManager.default.temporaryDirectory
            .appendingPathComponent("StrictRenewalAnisette", isDirectory: true)
        self.diagnosticLog = diagnosticLog
    }

    public func prepareV3Headers() async throws -> (clientInfo: V3ClientInfo, headers: SideSignHeaders) {
        do {
            let info = try await anisetteProvider.fetchClientInfo()
            if let encoded = try? JSONEncoder().encode(CachedV3ClientInfo(info: info, cachedAt: Date())) {
                try? sessionStore.writeData(encoded, account: Self.clientInfoCacheAccount)
            }
            var headers = SideSignHeaders()
            headers.grandSlam.userAgent = info.userAgent
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .clientInfoSync,
                succeeded: true,
                httpStatus: 200,
                summary: "Synced V3 client_info and user_agent"
            ))
            return (info, headers)
        } catch {
            if let cachedData = try? sessionStore.readData(account: Self.clientInfoCacheAccount),
               let cached = try? JSONDecoder().decode(CachedV3ClientInfo.self, from: cachedData),
               Date().timeIntervalSince(cached.cachedAt) < 24 * 60 * 60 {
                var headers = SideSignHeaders()
                headers.grandSlam.userAgent = cached.info.userAgent
                await diagnosticLog.record(RedactedDiagnosticEvent(
                    stage: .clientInfoSync,
                    succeeded: true,
                    summary: "V3 client_info timed out; reused 24h cached config"
                ))
                return (cached.info, headers)
            }
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .clientInfoSync,
                succeeded: false,
                summary: "V3 client_info sync failed: \(error.localizedDescription)"
            ))
            throw AuthCoordinatorError.anisetteSyncFailed(error.localizedDescription)
        }
    }

    public func verifyProvisioningChannel() async throws -> String {
        do {
            let prompt = try await anisetteProvider.probeProvisioningHandshake()
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .anisetteProvision,
                succeeded: true,
                summary: "HTTP/1.1 WebSocket handshake ready (\(prompt))"
            ))
            return prompt
        } catch {
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .anisetteProvision,
                succeeded: false,
                summary: "WebSocket handshake failed: \(error.localizedDescription)"
            ))
            throw AuthCoordinatorError.anisetteSyncFailed(error.localizedDescription)
        }
    }

    /// Generates Anisette headers using strict HTTP/1.1 V3 provisioning if `adi_pb` is absent.
    public func fetchAnisetteData(clientInfo: V3ClientInfo) async throws -> AnisetteData {
        try FileManager.default.createDirectory(at: provisioningDirectory, withIntermediateDirectories: true)
        let deviceID = try loadOrCreateDeviceIdentifier()
        let existingBlob = try? sessionStore.readData(account: Self.adiBlobAccount)

        let client = try AnisetteClient(
            provisioningDir: provisioningDirectory,
            clientInfo: clientInfo.clientInfo,
            userAgent: clientInfo.userAgent,
            lookupURL: Constants.Anisette.URLs.grandSlamLookup,
            requiredLibraries: Constants.Anisette.Libraries.requiredNames,
            provider: anisetteProvider
        )

        do {
            let (rawHeaders, newBlob) = try await client.getAnisetteData(
                identifier: deviceID,
                storage: .memory(existingBlob: existingBlob),
                headers: nil
            )
            if let newBlob, !newBlob.isEmpty {
                try sessionStore.writeData(newBlob, account: Self.adiBlobAccount)
            }
            let data = try AnisetteDataManager.validateAndCreateAnisetteData(from: rawHeaders)
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .anisetteHeaders,
                succeeded: true,
                summary: "Generated strict V3 Anisette headers"
            ))
            return data
        } catch {
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .anisetteHeaders,
                succeeded: false,
                summary: "Anisette V3 header generation failed: \(error.localizedDescription)"
            ))
            throw AuthCoordinatorError.anisetteSyncFailed(error.localizedDescription)
        }
    }

    /// Authenticates with Apple Account via GrandSlam SRP + user-supplied 2FA, then persists `AuthSession`.
    public func authenticate(
        appleID: String,
        password: String,
        verificationHandler: @escaping DeveloperPortal.VerificationHandler
    ) async throws -> AuthSession {
        let (clientInfo, headers) = try await prepareV3Headers()
        let anisetteData = try await fetchAnisetteData(clientInfo: clientInfo)
        let (authURLSession, portal) = makeEphemeralPortal(headers: headers)
        defer { authURLSession.finishTasksAndInvalidate() }

        do {
            let authSession = try await portal.authenticate(
                appleID: appleID,
                password: password,
                anisetteData: anisetteData,
                xcodeVersion: Self.xcodeVersion,
                verificationHandler: verificationHandler
            )
            let encoded = try JSONEncoder().encode(authSession)
            try sessionStore.writeData(encoded, account: Self.authSessionAccount)
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .appleAuthInit,
                succeeded: true,
                summary: "Apple Account authenticated and session persisted"
            ))
            return authSession
        } catch DeveloperPortalError.userCancelled {
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .apple2FA,
                succeeded: false,
                appleErrorCode: nil,
                summary: "User cancelled two-factor authentication locally"
            ))
            throw AuthCoordinatorError.authenticationFailed(CoreL10n.tr("用户已取消双重认证。", "Two-factor authentication cancelled."))
        } catch {
            let nsError = error as NSError
            let appleCode = Self.extractAppleErrorCode(from: error)
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .apple2FA,
                succeeded: false,
                appleErrorCode: appleCode,
                summary: "Apple auth rejected (\(nsError.domain) code=\(nsError.code)): \(error.localizedDescription)"
            ))
            throw AuthCoordinatorError.authenticationFailed(error.localizedDescription)
        }
    }

    private static func extractAppleErrorCode(from error: any Error) -> Int? {
        let description = String(describing: error)
        if let range = description.range(of: #"-\d{4,6}"#, options: .regularExpression),
           let code = Int(description[range]) {
            return code
        }
        return nil
    }

    public func loadPersistedSession() throws -> AuthSession? {
        guard let data = try sessionStore.readData(account: Self.authSessionAccount) else { return nil }
        return try JSONDecoder().decode(AuthSession.self, from: data)
    }

    public func clearAnisetteProvisioning() throws {
        try sessionStore.delete(account: Self.adiBlobAccount)
    }

    public func clearPersistedSession() throws {
        try sessionStore.delete(account: Self.authSessionAccount)
    }

    public nonisolated static func selectTeam(from teams: [Team], preferredTeamID: String?) throws -> Team {
        if let preferred = preferredTeamID?.trimmingCharacters(in: .whitespacesAndNewlines), !preferred.isEmpty {
            if let matched = teams.first(where: { $0.identifier.caseInsensitiveCompare(preferred) == .orderedSame }) {
                return matched
            }
            throw AuthCoordinatorError.teamNotFound(preferred)
        }
        guard let first = teams.first else {
            throw AuthCoordinatorError.authenticationFailed("No developer team found")
        }
        return first
    }

    public nonisolated static func deviceAlreadyRegisteredMessage(for error: any Error) -> String? {
        if let portalError = error as? DeveloperPortalError,
           case .deviceAlreadyRegistered(let cause) = portalError {
            return cause
        }
        if let serverError = error as? ServerError,
           case .underlyingError(let code, let message) = serverError,
           code == DeveloperPortalResultCodes.deviceAlreadyRegistered {
            return message
        }
        return nil
    }

    /// Validates a persisted `AuthSession` on cold launch and fetches Teams, Certificates,
    /// Devices, App IDs, and Provisioning Profiles without mutating any certificate.
    public func fetchDeveloperSnapshot(
        authSession: AuthSession,
        teamID: String? = nil
    ) async throws -> DeveloperPortalSnapshot {
        let (clientInfo, headers) = try await prepareV3Headers()
        let freshAnisette = try await fetchAnisetteData(clientInfo: clientInfo)
        let baseSession = authSession.session
        let freshSession = Session(
            dsid: baseSession.dsid,
            authToken: baseSession.authToken,
            anisetteData: freshAnisette,
            xcodeVersion: Self.xcodeVersion,
            machinePassword: baseSession.machinePassword,
            creationDate: baseSession.creationDate,
            expirationDate: baseSession.expirationDate,
            timeToLive: baseSession.timeToLive
        )

        let (authURLSession, portal) = makeEphemeralPortal(headers: headers)
        defer { authURLSession.finishTasksAndInvalidate() }

        let account = try await portal.fetchAccount(session: freshSession)
        let teams = try await portal.fetchTeams(for: account, session: freshSession)
        let selectedTeam = try Self.selectTeam(from: teams, preferredTeamID: teamID)

        async let certs = portal.fetchCertificates(for: selectedTeam, session: freshSession)
        async let devices = portal.fetchDevices(for: selectedTeam, types: .all, session: freshSession)
        async let appIDs = portal.fetchAppIDs(for: selectedTeam, session: freshSession)
        async let profiles = portal.listProvisioningProfiles(includeTeamProfiles: true, for: selectedTeam, session: freshSession)

        let resolvedCerts = try await certs
        let resolvedDevices = try await devices
        let resolvedAppIDs = try await appIDs
        let resolvedProfiles = try await profiles

        let deviceFeatures = resolvedDevices.prefix(10).map { device in
            "\(LocalDeviceManager.redactedUDIDFeature(device.identifier))[type=\(device.type.displayName)]"
        }.joined(separator: ",")
        let truncatedSuffix = resolvedDevices.count > 10 ? ",…(+\(resolvedDevices.count - 10))" : ""
        let teamIDsSummary = teams.map { "\($0.identifier)(\($0.type.displayName))" }.joined(separator: ",")
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: true,
            summary: "Portal snapshot: teamID=\(selectedTeam.identifier) teamType=\(selectedTeam.type.displayName) requestedTeamID=\(teamID ?? "default") allTeams=[\(teamIDsSummary)] certsCount=\(resolvedCerts.count) devicesCount=\(resolvedDevices.count) appIDsCount=\(resolvedAppIDs.count) profilesCount=\(resolvedProfiles.count) portalDevices=[\(deviceFeatures)\(truncatedSuffix)]"
        ))

        return DeveloperPortalSnapshot(
            account: account,
            teams: teams,
            selectedTeam: selectedTeam,
            certificates: resolvedCerts,
            devices: resolvedDevices,
            appIDs: resolvedAppIDs,
            profiles: resolvedProfiles
        )
    }

    /// Registers an authenticated device on Apple Developer Portal (`addDevice.action`)
    /// without creating, modifying, or revoking any certificates.
    public func registerDevice(
        name: String,
        identifier: String,
        type: DeviceType = .iPhone,
        team: Team,
        session: Session
    ) async throws -> DeviceRegistrationOutcome {
        let (clientInfo, headers) = try await prepareV3Headers()
        let freshAnisette = try await fetchAnisetteData(clientInfo: clientInfo)
        var freshSession = session
        freshSession.anisetteData = freshAnisette
        freshSession.xcodeVersion = Self.xcodeVersion

        let (authURLSession, portal) = makeEphemeralPortal(headers: headers)
        defer { authURLSession.finishTasksAndInvalidate() }

        let udidFeature = LocalDeviceManager.redactedUDIDFeature(identifier)
        do {
            let registered = try await portal.registerDevice(
                name: name,
                identifier: identifier,
                type: type,
                team: team,
                session: freshSession
            )
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: true,
                summary: "Portal registerDevice OK: teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(udidFeature) returned=\(LocalDeviceManager.redactedUDIDFeature(registered.identifier))"
            ))
            return .registered(deviceID: registered.deviceID, identifier: registered.identifier)
        } catch {
            if let alreadyDetail = Self.deviceAlreadyRegisteredMessage(for: error) {
                await diagnosticLog.record(RedactedDiagnosticEvent(
                    stage: .profileCheck,
                    succeeded: true,
                    appleErrorCode: DeveloperPortalResultCodes.deviceAlreadyRegistered,
                    summary: "Portal registerDevice already registered (code 35): teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(udidFeature)"
                ))
                return .alreadyRegistered(detail: alreadyDetail)
            }
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: false,
                appleErrorCode: Self.extractAppleErrorCode(from: error),
                summary: "Portal registerDevice failed: teamID=\(team.identifier) teamType=\(team.type.displayName) deviceUDIDPrefix=\(udidFeature) error=\(error.localizedDescription)"
            ))
            throw error
        }
    }

    /// Requests/downloads an updated provisioning profile for an existing App ID using ONLY
    /// an existing certificate ID (never creating or revoking certificates).
    public func downloadOrUpdateProfile(
        for appID: AppID,
        team: Team,
        certificateID: String,
        deviceIDs: [String],
        session: Session
    ) async throws -> ProvisioningProfile {
        let (clientInfo, headers) = try await prepareV3Headers()
        let freshAnisette = try await fetchAnisetteData(clientInfo: clientInfo)
        var freshSession = session
        freshSession.anisetteData = freshAnisette
        freshSession.xcodeVersion = Self.xcodeVersion

        let (authURLSession, portal) = makeEphemeralPortal(headers: headers)
        defer { authURLSession.finishTasksAndInvalidate() }

        let profile = try await portal.downloadProvisioningProfile(
            for: appID,
            isTeamProfile: true,
            subPlatform: nil,
            deviceType: .iphone,
            team: team,
            session: freshSession
        )
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: true,
            summary: "Downloaded profile for \(appID.bundleIdentifier) (expires \(profile.expirationDate))"
        ))
        return profile
    }

    private func makeEphemeralPortal(headers: SideSignHeaders) -> (URLSession, DeveloperPortal) {
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        let authURLSession = URLSession(configuration: config)

        let log = self.diagnosticLog
        let portal = DeveloperPortal(session: authURLSession, customHeaders: headers) { diag in
            let stage: DiagnosticStage = switch diag.phase {
            case .srpInit, .srpComplete, .tokenExchange, .developerAccountLookup, .teamLookup, .sessionSave:
                .appleAuthInit
            case .trustedDeviceCodeRequest, .trustedDeviceCodeVerification,
                 .smsCodeRequest, .smsCodeVerification,
                 .voiceCodeRequest, .voiceCodeVerification:
                .apple2FA
            }
            let ok = (diag.httpStatus.map { (200...299).contains($0) } ?? true)
                && (diag.appleErrorCode ?? 0) == 0
                && diag.transportCode == nil
            let summary = "phase=\(diag.phase.rawValue) http=\(diag.httpStatus.map(String.init) ?? "nil") ec=\(diag.appleErrorCode.map(String.init) ?? "nil") hsc=\(diag.appleStatusCode.map(String.init) ?? "nil") transport=\(diag.transportCode.map(String.init) ?? "nil")"
            Task {
                await log.record(RedactedDiagnosticEvent(
                    stage: stage,
                    succeeded: ok,
                    httpStatus: diag.httpStatus,
                    appleErrorCode: diag.appleErrorCode ?? diag.appleStatusCode,
                    summary: summary
                ))
            }
        }
        return (authURLSession, portal)
    }

    private func loadOrCreateDeviceIdentifier() throws -> UUID {
        if let data = try sessionStore.readData(account: Self.deviceIdentifierAccount),
           let str = String(data: data, encoding: .utf8),
           let uuid = UUID(uuidString: str) {
            return uuid
        }
        let fresh = UUID()
        try sessionStore.writeData(Data(fresh.uuidString.utf8), account: Self.deviceIdentifierAccount)
        return fresh
    }
}
