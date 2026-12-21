import Foundation
import Network
import Observation
import SideSign
import StrictRenewalCore

enum SessionConnectionState: Equatable {
    case restoring(String?)
    case signedOut
    case signingIn
    case signedIn(String)
    case networkError(email: String, message: String)
    case sessionExpired(String)
}

enum DeviceConnectionState: Equatable {
    case unknown
    case scanning
    case connected(appCount: Int, profileCount: Int)
    case vpnDisconnected(String)
    case error(String)
}

@MainActor @Observable final class VerificationViewModel {
    var appLanguage: AppLanguage = CoreL10n.currentLanguage {
        didSet {
            CoreL10n.currentLanguage = appLanguage
        }
    }
    var serverURLText = "https://new.ani.sidestore.io"
    var appleID = ""
    var password = ""

    private(set) var identityStatus = CoreL10n.tr("未检查", "Not Checked")
    private(set) var loadedIdentity: LoadedSigningIdentity?
    private(set) var identityImportMessage: String?
    private(set) var identityImportSucceeded = false
    private(set) var hasPairingFile = false
    private(set) var pairingInfo: ValidatedPairingFile?
    private(set) var pairingImportMessage: String?
    private(set) var pairingImportSucceeded = false

    var remotePairingPortMode: RemotePairingPortMode = .automatic {
        didSet {
            guard oldValue != remotePairingPortMode else { return }
            portDiscovery.portMode = remotePairingPortMode
            manualPortValidationError = nil
            if remotePairingPortMode != .manualOverride || portDiscovery.manualOverridePort != nil {
                if hasPairingFile && pairingInfo?.protocolKind == .rppairing {
                    requestDeviceRescan()
                }
            }
        }
    }
    var manualRemotePairingPortText: String = ""
    private(set) var manualPortValidationError: String?
    private(set) var lastDiscoveredRemotePairingPort: UInt16?

    private(set) var anisetteStatus = CoreL10n.tr("未测试", "Not Tested")
    private(set) var authStatus = CoreL10n.tr("正在恢复会话…", "Restoring session…")
    private(set) var sessionState: SessionConnectionState = .restoring(nil)
    private(set) var busy = false

    private(set) var activeSession: AuthSession?
    private(set) var snapshot: DeveloperPortalSnapshot?
    private(set) var diagnosticEvents: [RedactedDiagnosticEvent] = []
    private(set) var lastProfileMessage: String?

    private(set) var deviceStatus = CoreL10n.tr("未扫描本机描述文件", "Not Scanned")
    private(set) var deviceConnectionState: DeviceConnectionState = .unknown
    private(set) var deviceUDID: String?
    private(set) var installedProfiles: [InstalledProfileSnapshot] = []
    private(set) var discoveredApps: [ManagedAppTarget] = {
        guard let data = UserDefaults.standard.data(forKey: "strictRenewal.lastVerifiedApps.v1") else { return [] }
        return (try? JSONDecoder().decode([ManagedAppTarget].self, from: data)) ?? []
    }()
    private(set) var appIconImages: [String: Data] = [:]
    private var installedAppInventory: [InstalledApplication] = []
    private var scanInProgress = false
    private var inventoryVerification = InventoryVerification()
    private var scanPending = false
    private var deviceForeground = true
    private let networkMonitor = NWPathMonitor()
    private var networkMonitorStarted = false

    var canRenewConfirmedApps: Bool {
        if case .connected = deviceConnectionState { return inventoryVerification.isVerified && !busy && !discoveredApps.isEmpty }
        return false
    }

    private func requestDeviceRescan() {
        inventoryVerification.invalidate()
        deviceConnectionState = .unknown
        scanPending = true
        reminderManager.cancelSchedule()
        guard deviceForeground, !busy, loadedIdentity != nil, hasPairingFile else { return }
        Task { await scanLocalDeviceApps() }
    }

    func setDeviceForeground(_ foreground: Bool) {
        deviceForeground = foreground
        if foreground { requestDeviceRescan() }
    }

    private func startDeviceNetworkMonitor() {
        guard !networkMonitorStarted else { return }
        networkMonitorStarted = true
        networkMonitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in self?.requestDeviceRescan() }
        }
        networkMonitor.start(queue: DispatchQueue(label: "strictRenewal.deviceNetwork"))
    }
    private(set) var customAppNames: [String: String] = UserDefaults.standard.dictionary(forKey: "strictRenewal.customAppNames") as? [String: String] ?? [:]
    private(set) var customAppSymbols: [String: String] = UserDefaults.standard.dictionary(forKey: "strictRenewal.customAppSymbols") as? [String: String] ?? [:]
    private(set) var renewalReports: [AppRenewalReport] = []
    private(set) var renewalProgressMessage: String?

    var failedRenewalDetails: [RenewalFailureDetail] {
        AppRenewalReport.failureDetails(from: renewalReports)
    }

    var hasRecentRenewalSection: Bool {
        renewalProgressMessage != nil || !failedRenewalDetails.isEmpty
    }

    private let deviceManager: LocalDeviceManager
    private let portDiscovery: RemotePairingPortDiscovery
    let reminderManager = ExpirationReminderManager()
    private(set) var reminderStatus: String?

    var pendingTwoFactor: TwoFactorPromptState?
    var submittingTwoFactor = false
    private var twoFactorContinuation: CheckedContinuation<TwoFactorResponse, any Error>?
    private var lastSubmittedChannel: (mode: String, phoneID: String?)?

    private static let remembered2FAModeKey = "strictRenewal.last2FAMode"
    private static let remembered2FAPhoneIDKey = "strictRenewal.last2FAPhoneID"

    private let diagnosticLog: DiagnosticLog

    init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let logURL = docs?.appendingPathComponent("StrictRenewalDiagnosticLog.json")
        let log = DiagnosticLog(fileURL: logURL)
        let discovery = RemotePairingPortDiscovery()
        self.diagnosticLog = log
        self.portDiscovery = discovery
        self.deviceManager = LocalDeviceManager(diagnosticLog: log, portDiscovery: discovery)
        self.remotePairingPortMode = discovery.portMode
        self.manualRemotePairingPortText = discovery.manualOverridePort.map(String.init) ?? ""
        self.lastDiscoveredRemotePairingPort = discovery.lastDiscoveredPort
    }

    private var currentBundleID: String {
        Bundle.main.bundleIdentifier ?? ""
    }

    var appVersionDisplay: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.8.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0800"
        return "\(short) (\(build))"
    }

    private func makeCoordinator() throws -> AppleAuthCoordinator {
        guard let url = URL(string: serverURLText.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw AuthCoordinatorError.invalidConfiguration(CoreL10n.tr("无效的 Anisette 服务器地址", "Invalid Anisette server URL"))
        }
        return try AppleAuthCoordinator(
            serverURL: url,
            keychainService: currentBundleID,
            diagnosticLog: diagnosticLog
        )
    }

    var isInitialSetupComplete: Bool {
        loadedIdentity != nil && hasPairingFile && activeSession != nil
    }

    func startupChecks() async {
        diagnosticEvents = await diagnosticLog.snapshot()
        refreshPairingFilePresence()
        checkStoredIdentity()
        await restorePersistedSession()
        startDeviceNetworkMonitor()
        Task { [weak self] in
            await self?.scanLocalDeviceApps()
        }
    }

    func refreshPairingFilePresence() {
        lastDiscoveredRemotePairingPort = portDiscovery.lastDiscoveredPort
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            hasPairingFile = false
            pairingInfo = nil
            return
        }
        let pairingURL = docs.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        guard FileManager.default.fileExists(atPath: pairingURL.path) else {
            hasPairingFile = false
            pairingInfo = nil
            return
        }
        do {
            pairingInfo = try LocalDeviceManager.loadValidatedPairingFile(from: pairingURL)
            hasPairingFile = true
        } catch {
            pairingInfo = nil
            hasPairingFile = false
            pairingImportSucceeded = false
            pairingImportMessage = CoreL10n.tr("现有配对文件无效：\(error.localizedDescription)", "Existing pairing file is invalid: \(error.localizedDescription)")
        }
    }

    func applyManualRemotePairingPort() {
        let trimmed = manualRemotePairingPortText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = RemotePairingPortDiscovery.parsePort(trimmed) else {
            manualPortValidationError = CoreL10n.tr("请输入 1–65535 之间的有效端口号", "Enter a valid port number between 1 and 65535")
            return
        }
        manualPortValidationError = nil
        manualRemotePairingPortText = "\(port)"
        portDiscovery.manualOverridePort = port
        if remotePairingPortMode != .manualOverride {
            remotePairingPortMode = .manualOverride
        } else if hasPairingFile && pairingInfo?.protocolKind == .rppairing {
            requestDeviceRescan()
        }
    }

    func importSigningIdentity(from url: URL, passphrase: String) async {
        do {
            let data = try SigningIdentityStore.readSecurityScopedPKCS12Data(from: url)
            await importSigningIdentity(data: data, passphrase: passphrase)
        } catch {
            await recordIdentityImportFailure(error.localizedDescription)
        }
    }

    func importSigningIdentity(data: Data, passphrase: String) async {
        do {
            let store = SigningIdentityStore(service: currentBundleID)
            let loaded = try store.importAndStorePKCS12(data, passphrase: passphrase)
            loadedIdentity = loaded
            identityStatus = CoreL10n.tr("已导入并验证身份：\(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)", "Imported & verified: \(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)")
            identityImportSucceeded = true
            identityImportMessage = CoreL10n.tr("导入成功：\(loaded.commonName)", "Imported: \(loaded.commonName)")
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: true,
                summary: "Imported PKCS#12 signing identity (\(loaded.certificateSHA256.prefix(12)))"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
            if hasPairingFile {
                await scanLocalDeviceApps()
            }
        } catch {
            await recordIdentityImportFailure(error.localizedDescription)
        }
    }

    func recordIdentityImportFailure(_ message: String) async {
        identityImportSucceeded = false
        identityImportMessage = CoreL10n.tr("导入失败：\(message)", "Import failed: \(message)")
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: false,
            summary: "PKCS#12 import failed: \(message)"
        ))
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func importPairingFile(from url: URL) async {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            await recordPairingImportFailure(CoreL10n.tr("无法访问 Documents 目录", "Unable to access Documents directory"))
            return
        }
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let validated = try LocalDeviceManager.installPairingFile(from: url, toDocuments: docs)
            pairingInfo = validated
            hasPairingFile = true
            let jsonNoteZH = validated.convertedFromJSON ? "，JSON 已自动转换" : ""
            let jsonNoteEN = validated.convertedFromJSON ? ", converted from JSON" : ""
            pairingImportSucceeded = true
            pairingImportMessage = CoreL10n.tr(
                "配对文件已验证并导入（\(validated.protocolKind.shortBadge)\(jsonNoteZH)）",
                "Pairing file validated & imported (\(validated.protocolKind.shortBadge)\(jsonNoteEN))"
            )
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: true,
                summary: "Imported pairing file: protocol=\(validated.protocolKind.rawValue) id=\(validated.identifierPrefix) convertedFromJSON=\(validated.convertedFromJSON)"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
            await scanLocalDeviceApps()
        } catch {
            pairingImportSucceeded = false
            pairingImportMessage = CoreL10n.tr("配对文件无效：\(error.localizedDescription)", "Invalid pairing file: \(error.localizedDescription)")
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: false,
                summary: "Pairing file import failed: \(error.localizedDescription)"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
        }
    }

    func recordPairingImportFailure(_ message: String) async {
        pairingImportSucceeded = false
        pairingImportMessage = CoreL10n.tr("配对文件导入失败：\(message)", "Pairing file import failed: \(message)")
        await diagnosticLog.record(RedactedDiagnosticEvent(
            stage: .profileCheck,
            succeeded: false,
            summary: "Pairing file import failed: \(message)"
        ))
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func checkStoredIdentity() {
        let store = SigningIdentityStore(service: currentBundleID)
        do {
            let loaded = try store.loadExistingStoredIdentity(
                legacyServices: [currentBundleID, "com.SideStore.SideStore"]
            )
            loadedIdentity = loaded
            identityStatus = CoreL10n.tr("已复用原身份：\(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)", "Reused identity: \(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)")
        } catch {
            loadedIdentity = nil
            identityStatus = CoreL10n.tr("原身份检查失败：\(error.localizedDescription)", "Identity check failed: \(error.localizedDescription)")
        }
    }

    func testAnisetteV3Handshake() async {
        busy = true
        defer { busy = false }
        do {
            let coordinator = try makeCoordinator()
            let (clientInfo, _) = try await coordinator.prepareV3Headers()
            let prompt = try await coordinator.verifyProvisioningChannel()
            _ = try await coordinator.fetchAnisetteData(clientInfo: clientInfo)
            anisetteStatus = CoreL10n.tr("V3 完整预配及认证头生成成功（握手提示：\(prompt)）", "V3 provisioning and headers succeeded (prompt: \(prompt))")
        } catch {
            anisetteStatus = CoreL10n.tr("V3 测试失败：\(error.localizedDescription)", "V3 test failed: \(error.localizedDescription)")
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func resetAnisetteProvisioning() async {
        do {
            let coordinator = try makeCoordinator()
            try await coordinator.clearAnisetteProvisioning()
            anisetteStatus = CoreL10n.tr("已重置 Anisette V3 预配状态（未触动签名身份）", "Reset Anisette V3 provisioning (signing identity untouched)")
        } catch {
            anisetteStatus = CoreL10n.tr("重置失败：\(error.localizedDescription)", "Reset failed: \(error.localizedDescription)")
        }
    }

    func signIn() async {
        let trimmedID = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedID.isEmpty, !password.isEmpty else {
            authStatus = CoreL10n.tr("请输入 Apple Account 和密码", "Enter Apple Account and password")
            return
        }
        busy = true
        sessionState = .signingIn
        defer {
            busy = false
            password = ""
        }
        do {
            let coordinator = try makeCoordinator()
            let session = try await coordinator.authenticate(appleID: trimmedID, password: password) { [weak self] request in
                guard let self else { return .cancel }
                return try await self.promptTwoFactor(request)
            }
            pendingTwoFactor = nil
            submittingTwoFactor = false
            if let lastSubmittedChannel {
                UserDefaults.standard.set(lastSubmittedChannel.mode, forKey: Self.remembered2FAModeKey)
                if let phoneID = lastSubmittedChannel.phoneID {
                    UserDefaults.standard.set(phoneID, forKey: Self.remembered2FAPhoneIDKey)
                }
            }
            activeSession = session
            sessionState = .signedIn(session.account.appleID)
            authStatus = CoreL10n.tr("登录成功并已持久化：\(session.account.appleID)", "Signed in and persisted: \(session.account.appleID)")
            snapshot = try await coordinator.fetchDeveloperSnapshot(authSession: session)
            await scanLocalDeviceApps()
        } catch {
            pendingTwoFactor = nil
            submittingTwoFactor = false
            sessionState = .signedOut
            authStatus = CoreL10n.tr("登录失败：\(error.localizedDescription)", "Sign-in failed: \(error.localizedDescription)")
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func restorePersistedSession() async {
        let coordinator: AppleAuthCoordinator
        do {
            coordinator = try makeCoordinator()
        } catch {
            sessionState = .signedOut
            authStatus = CoreL10n.tr("会话恢复失败：\(error.localizedDescription)", "Session restore failed: \(error.localizedDescription)")
            return
        }

        let restored: AuthSession?
        do {
            restored = try await coordinator.loadPersistedSession()
        } catch {
            sessionState = .signedOut
            authStatus = CoreL10n.tr("读取本地会话失败：\(error.localizedDescription)", "Failed to read local session: \(error.localizedDescription)")
            diagnosticEvents = await diagnosticLog.snapshot()
            return
        }

        guard let restored else {
            activeSession = nil
            sessionState = .signedOut
            authStatus = CoreL10n.tr("未登录（无持久化会话）", "Signed out (no persisted session)")
            diagnosticEvents = await diagnosticLog.snapshot()
            return
        }

        activeSession = restored
        sessionState = .restoring(restored.account.appleID)
        authStatus = CoreL10n.tr("正在验证会话：\(restored.account.appleID)", "Verifying session: \(restored.account.appleID)")

        do {
            snapshot = try await coordinator.fetchDeveloperSnapshot(authSession: restored)
            sessionState = .signedIn(restored.account.appleID)
            authStatus = CoreL10n.tr("冷启动会话复用成功：\(restored.account.appleID)", "Session restored: \(restored.account.appleID)")
        } catch {
            let msg = error.localizedDescription
            let lower = msg.lowercased()
            let isExpired = msg.contains("1100")
                || msg.contains("2020")
                || msg.contains("22406")
                || lower.contains("expired")
                || lower.contains("unauthorized")
                || lower.contains("invalid session")
                || lower.contains("not logged in")
            if isExpired {
                sessionState = .sessionExpired(msg)
            } else {
                sessionState = .networkError(email: restored.account.appleID, message: msg)
            }
            authStatus = CoreL10n.tr("会话验证失败：\(msg)", "Session verification failed: \(msg)")
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func signOut() async {
        do {
            let coordinator = try makeCoordinator()
            try await coordinator.clearPersistedSession()
            activeSession = nil
            snapshot = nil
            sessionState = .signedOut
            authStatus = CoreL10n.tr("已退出登录（原签名身份保留）", "Signed out (signing identity preserved)")
        } catch {
            authStatus = CoreL10n.tr("退出失败：\(error.localizedDescription)", "Sign-out failed: \(error.localizedDescription)")
        }
    }

    func scanLocalDeviceApps() async {
        guard !scanInProgress else { return }
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first,
              let identity = loadedIdentity else {
            deviceConnectionState = .unknown
            return
        }
        let wasBusy = busy
        scanInProgress = true
        scanPending = false
        inventoryVerification.invalidate()
        let generation = inventoryVerification.generation
        busy = true
        deviceConnectionState = .scanning
        defer {
            scanInProgress = false
            busy = wasBusy
            if scanPending && deviceForeground && !wasBusy {
                Task { await scanLocalDeviceApps() }
            }
        }
        do {
            await deviceManager.beginScanSession()
            let udid = try await deviceManager.ensureConnected(documentsDirectory: docs)
            lastDiscoveredRemotePairingPort = portDiscovery.lastDiscoveredPort
            let profiles = try await deviceManager.readInstalledProfiles(documentsDirectory: docs)
            guard let teamID = profiles.first(where: {
                      $0.bundleID == currentBundleID
                          && LocalDeviceManager.containsNormalizedUDID($0.deviceUDIDs, matching: udid)
                          && $0.certificateSHA256s.contains(identity.certificateSHA256.lowercased())
                  })?.teamID else {
                throw LocalDeviceError.inventoryUnavailable
            }
            let profileIDs = LocalDeviceManager.matchingProfileIDs(profiles, teamID: teamID,
                certificateSHA256: identity.certificateSHA256, deviceUDID: udid)
            let inventory = try await deviceManager.readInstalledApplications(documentsDirectory: docs, profileBundleIDs: profileIDs)
            // Our own running app must be included in a complete inventory.
            guard inventory.contains(where: { $0.bundleID == currentBundleID }) else {
                throw LocalDeviceError.inventoryUnavailable
            }
            let targets = LocalDeviceManager.discoverTargets(
                from: profiles, installedApps: inventory,
                teamID: teamID, certificateSHA256: identity.certificateSHA256,
                deviceUDID: udid, selfBundleID: currentBundleID,
                customAppNames: customAppNames
            )
            guard generation == inventoryVerification.generation else { return }
            deviceUDID = udid
            installedProfiles = profiles
            installedAppInventory = inventory
            discoveredApps = targets
            if let data = try? JSONEncoder().encode(targets) {
                UserDefaults.standard.set(data, forKey: "strictRenewal.lastVerifiedApps.v1")
            }
            // Cancel any old reminder derived from a different inventory before fetching icons.
            reminderStatus = await reminderManager.updateSchedule(for: targets)
            await loadAndFetchIcons(for: targets, documentsDirectory: docs)
            guard inventoryVerification.confirm(generation: generation) else {
                reminderManager.cancelSchedule()
                return
            }
            deviceConnectionState = .connected(appCount: targets.count, profileCount: profiles.count)
            deviceStatus = CoreL10n.tr("已发现 \(targets.count) 个可续签应用（共 \(profiles.count) 份描述文件）", "Discovered \(targets.count) apps (\(profiles.count) profiles)")
            await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true,
                summary: "Local scan OK: profiles=\(profiles.count) installed=\(inventory.count) discovered=\(targets.count) extensions=\(targets.flatMap(\.extensions).count)"))
        } catch {
            lastDiscoveredRemotePairingPort = portDiscovery.lastDiscoveredPort
            guard generation == inventoryVerification.generation else { return }
            let msg = error.localizedDescription
            if let deviceError = error as? LocalDeviceError, case .vpnDisconnected = deviceError {
                deviceConnectionState = .vpnDisconnected(msg)
            } else {
                deviceConnectionState = .error(msg)
            }
            deviceStatus = CoreL10n.tr("扫描失败，待核实：\(msg)", "Scan failed, verification pending: \(msg)")
            // Retain the last display snapshot; do not notify or renew from it.
            reminderStatus = await reminderManager.updateSchedule(for: [])
            await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: false,
                summary: "Local scan failed: \(msg)"))
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func renewSingleApp(_ target: ManagedAppTarget) async {
        guard canRenewConfirmedApps, let confirmedTarget = discoveredApps.first(where: { $0.bundleID == target.bundleID }) else {
            renewalProgressMessage = LocalDeviceError.unverifiedTarget.localizedDescription
            return
        }
        let target = confirmedTarget
        guard let session = activeSession else {
            renewalProgressMessage = CoreL10n.tr("续签失败：未登录 Apple Account。", "Renewal failed: Not signed in to Apple Account.")
            return
        }
        guard let identity = loadedIdentity else {
            renewalProgressMessage = CoreL10n.tr("续签失败：未检测到已存原开发签名身份。", "Renewal failed: Signing identity missing.")
            return
        }
        guard let udid = deviceUDID else {
            renewalProgressMessage = CoreL10n.tr("续签失败：未获取到本机 UDID，请先扫描本机描述文件。", "Renewal failed: Device UDID unavailable. Please scan first.")
            return
        }
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            renewalProgressMessage = CoreL10n.tr("续签失败：无法访问 Documents 目录。", "Renewal failed: Unable to access Documents directory.")
            return
        }

        busy = true
        renewalReports = []
        renewalProgressMessage = CoreL10n.tr("正在核验签名身份…", "Verifying signing identity…")
        await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: "User tapped renew for \(target.bundleID)"))
        defer { busy = false }

        do {
            let coordinator = try makeCoordinator()
            renewalProgressMessage = CoreL10n.tr("正在同步 Apple 开发者账号资源…", "Syncing Apple Developer Portal resources…")
            let freshSnapshot = try await coordinator.fetchDeveloperSnapshot(authSession: session, teamID: target.teamID)
            snapshot = freshSnapshot

            let engine = ProfileRenewalEngine(authCoordinator: coordinator, deviceManager: deviceManager, diagnosticLog: diagnosticLog)
            let report = try await engine.renewApp(
                target,
                authSession: session,
                snapshot: freshSnapshot,
                identity: identity,
                deviceUDID: udid,
                installedProfiles: installedProfiles,
                documentsDirectory: docs,
                snapshotAlreadyRefreshed: true,
                onProgress: { [weak self] message in
                    Task { @MainActor in self?.renewalProgressMessage = message }
                }
            )
            renewalReports = [report]
            if report.allSucceeded {
                let latestExp = report.components.compactMap(\.newExpiration).max()
                renewalProgressMessage = CoreL10n.tr("续签成功：\(target.displayName)", "Renewed: \(target.displayName)") + (latestExp.map { CoreL10n.tr("（新到期：\($0.formatted(date: .abbreviated, time: .shortened))）", " (Expires: \($0.formatted(date: .abbreviated, time: .shortened)))") } ?? "")
            } else {
                let firstErr = report.components.first(where: { !$0.succeeded })?.errorMessage ?? CoreL10n.tr("部分组件失败", "Some components failed")
                renewalProgressMessage = CoreL10n.tr("续签失败：\(firstErr)", "Renewal failed: \(firstErr)")
            }
            await scanLocalDeviceApps()
        } catch {
            let msg = CoreL10n.tr("续签失败：\(error.localizedDescription)", "Renewal failed: \(error.localizedDescription)")
            renewalProgressMessage = msg
            renewalReports = [AppRenewalReport(
                mainBundleID: target.bundleID,
                displayName: target.displayName,
                components: [RenewalComponentOutcome(bundleID: target.bundleID, succeeded: false, errorMessage: error.localizedDescription)]
            )]
            await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: false, summary: "Renew failed for \(target.bundleID): \(error.localizedDescription)"))
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func renewAllApps() async {
        guard canRenewConfirmedApps else {
            renewalProgressMessage = LocalDeviceError.unverifiedTarget.localizedDescription
            return
        }
        guard let session = activeSession else {
            renewalProgressMessage = CoreL10n.tr("批量续签失败：未登录 Apple Account。", "Batch renewal failed: Not signed in.")
            return
        }
        guard let identity = loadedIdentity else {
            renewalProgressMessage = CoreL10n.tr("批量续签失败：未检测到已存原开发签名身份。", "Batch renewal failed: Signing identity missing.")
            return
        }
        guard let udid = deviceUDID, !discoveredApps.isEmpty else {
            renewalProgressMessage = CoreL10n.tr("批量续签失败：请先扫描本机已安装描述文件。", "Batch renewal failed: Please scan device first.")
            return
        }
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            renewalProgressMessage = CoreL10n.tr("批量续签失败：无法访问 Documents 目录。", "Batch renewal failed: Unable to access Documents directory.")
            return
        }

        busy = true
        renewalReports = []
        renewalProgressMessage = CoreL10n.tr("正在核验签名身份…", "Verifying signing identity…")
        await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: "User tapped batch renew (\(discoveredApps.count) apps)"))
        defer { busy = false }

        do {
            let coordinator = try makeCoordinator()
            renewalProgressMessage = CoreL10n.tr("正在同步 Apple 开发者账号资源…", "Syncing Apple Developer Portal resources…")
            let freshSnapshot = try await coordinator.fetchDeveloperSnapshot(
                authSession: session,
                teamID: discoveredApps.first?.teamID
            )
            snapshot = freshSnapshot

            let engine = ProfileRenewalEngine(authCoordinator: coordinator, deviceManager: deviceManager, diagnosticLog: diagnosticLog)
            let reports = await engine.renewAll(
                discoveredApps,
                authSession: session,
                snapshot: freshSnapshot,
                identity: identity,
                deviceUDID: udid,
                installedProfiles: installedProfiles,
                documentsDirectory: docs,
                snapshotAlreadyRefreshed: true,
                onProgress: { [weak self] message in
                    Task { @MainActor in self?.renewalProgressMessage = message }
                }
            )
            renewalReports = reports
            let okCount = reports.filter(\.allSucceeded).count
            renewalProgressMessage = CoreL10n.tr("批量续签完成：\(okCount)/\(reports.count) 个应用通过回读验证", "Batch renewal complete: \(okCount)/\(reports.count) verified")
            await scanLocalDeviceApps()
        } catch {
            let msg = CoreL10n.tr("批量续签失败：\(error.localizedDescription)", "Batch renewal failed: \(error.localizedDescription)")
            renewalProgressMessage = msg
            await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: false, summary: "Batch renew failed: \(error.localizedDescription)"))
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func refreshProfile(for appID: AppID) async {
        let matchedTarget = discoveredApps.first(where: {
            $0.bundleID == appID.bundleIdentifier || $0.extensions.contains(where: { $0.bundleID == appID.bundleIdentifier })
        })
        guard canRenewConfirmedApps,
              let matchedTarget,
              let session = activeSession,
              let snap = snapshot,
              let team = snap.teams.first(where: { $0.identifier == matchedTarget.teamID }) ?? snap.selectedTeam ?? snap.teams.first else { return }
        guard let cert = snap.certificates.first else {
            lastProfileMessage = CoreL10n.tr("服务器未找到现有开发证书，已停止（禁止自动创建证书）。", "No existing development certificate found on portal; stopped.")
            return
        }
        busy = true
        defer { busy = false }
        do {
            let coordinator = try makeCoordinator()
            let profile = try await coordinator.downloadOrUpdateProfile(
                for: appID,
                team: team,
                certificateID: cert.identifier ?? "",
                deviceIDs: snap.devices.compactMap(\.identifier),
                session: session.session
            )
            lastProfileMessage = CoreL10n.tr("已获取 \(appID.bundleIdentifier) 描述文件，到期：\(profile.expirationDate.formatted(date: .abbreviated, time: .shortened))", "Fetched profile for \(appID.bundleIdentifier), expires: \(profile.expirationDate.formatted(date: .abbreviated, time: .shortened))")
        } catch {
            lastProfileMessage = CoreL10n.tr("获取描述文件失败：\(error.localizedDescription)", "Failed to fetch profile: \(error.localizedDescription)")
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    private func promptTwoFactor(_ request: TwoFactorRequest) async throws -> TwoFactorResponse {
        if case .selectDeliveryMethod(_, let phones) = request,
           let savedMode = UserDefaults.standard.string(forKey: Self.remembered2FAModeKey) {
            if savedMode == "sms" {
                let savedID = UserDefaults.standard.string(forKey: Self.remembered2FAPhoneIDKey)
                let targetID = (savedID.flatMap { id in phones.contains(where: { $0.id == id }) ? id : nil })
                    ?? phones.first?.id
                    ?? savedID
                    ?? "1"
                lastSubmittedChannel = ("sms", targetID)
                return .requestSMS(phoneID: targetID)
            } else if savedMode == "trustedDevice" {
                lastSubmittedChannel = ("trustedDevice", nil)
                return .requestTrustedDevice
            }
        }

        await MainActor.run {
            let stableID = self.pendingTwoFactor?.id ?? UUID()
            self.submittingTwoFactor = false
            self.pendingTwoFactor = TwoFactorPromptState(id: stableID, request: request)
        }
        return try await withCheckedThrowingContinuation { continuation in
            self.twoFactorContinuation = continuation
        }
    }

    func clearDiagnosticLogs() async {
        await diagnosticLog.clear()
        diagnosticEvents = []
    }

    func exportDiagnosticLogsText() async -> String {
        await diagnosticLog.exportJSONText()
    }

    func setCustomAppearance(bundleID: String, customName: String?, customSymbol: String?) {
        let trimmed = customName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty {
            customAppNames.removeValue(forKey: bundleID)
        } else {
            customAppNames[bundleID] = trimmed
        }
        UserDefaults.standard.set(customAppNames, forKey: "strictRenewal.customAppNames")

        let sym = customSymbol?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if sym.isEmpty {
            customAppSymbols.removeValue(forKey: bundleID)
        } else {
            customAppSymbols[bundleID] = sym
        }
        UserDefaults.standard.set(customAppSymbols, forKey: "strictRenewal.customAppSymbols")

        // Use only the last confirmed installed-app inventory when reapplying display names.
        if !installedProfiles.isEmpty, let identity = loadedIdentity, let udid = deviceUDID,
           let teamID = discoveredApps.first?.teamID {
            discoveredApps = LocalDeviceManager.discoverTargets(
                from: installedProfiles, installedApps: installedAppInventory,
                teamID: teamID, certificateSHA256: identity.certificateSHA256,
                deviceUDID: udid, selfBundleID: currentBundleID, customAppNames: customAppNames
            )
        }
    }

    private func iconCacheDirectory() -> URL? {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first?
            .appendingPathComponent("AppIcons", isDirectory: true)
    }

    private func loadAndFetchIcons(for apps: [ManagedAppTarget], documentsDirectory docs: URL) async {
        let cacheDir = iconCacheDirectory()
        if let cacheDir {
            try? FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        }
        var updated = appIconImages
        for app in apps {
            let safeName = app.bundleID.replacingOccurrences(of: "/", with: "_") + ".png"
            let fileURL = cacheDir?.appendingPathComponent(safeName)
            if updated[app.bundleID] == nil, let fileURL, let cached = try? Data(contentsOf: fileURL), !cached.isEmpty {
                updated[app.bundleID] = cached
            }
            if let png = await deviceManager.fetchAppIconPNGData(bundleID: app.bundleID, documentsDirectory: docs), !png.isEmpty {
                updated[app.bundleID] = png
                if let fileURL {
                    try? png.write(to: fileURL, options: .atomic)
                }
            }
        }
        appIconImages = updated
    }

    func updateReminders() async {
        reminderStatus = await reminderManager.updateSchedule(for: canRenewConfirmedApps ? discoveredApps : [])
    }

    func submitTwoFactorResponse(_ response: TwoFactorResponse) {
        guard let continuation = twoFactorContinuation else { return }
        twoFactorContinuation = nil
        switch response {
        case .cancel:
            submittingTwoFactor = false
            pendingTwoFactor = nil
        case .requestSMS(let phoneID):
            lastSubmittedChannel = ("sms", phoneID)
            submittingTwoFactor = true
        case .requestTrustedDevice, .resendTrustedDevice:
            lastSubmittedChannel = ("trustedDevice", nil)
            submittingTwoFactor = true
        case .verificationCode, .requestVoice:
            submittingTwoFactor = true
        }
        continuation.resume(returning: response)
    }
}

struct TwoFactorPromptState: Identifiable, Equatable {
    let id: UUID
    let request: TwoFactorRequest
}
