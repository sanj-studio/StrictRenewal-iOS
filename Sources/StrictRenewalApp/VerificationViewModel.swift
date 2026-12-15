import Foundation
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
    var serverURLText = "https://new.ani.sidestore.io"
    var appleID = ""
    var password = ""

    private(set) var identityStatus = "未检查"
    private(set) var loadedIdentity: LoadedSigningIdentity?
    private(set) var identityImportMessage: String?
    private(set) var hasPairingFile = false
    private(set) var pairingImportMessage: String?

    private(set) var anisetteStatus = "未测试"
    private(set) var authStatus = "正在恢复会话…"
    private(set) var sessionState: SessionConnectionState = .restoring(nil)
    private(set) var busy = false

    private(set) var activeSession: AuthSession?
    private(set) var snapshot: DeveloperPortalSnapshot?
    private(set) var diagnosticEvents: [RedactedDiagnosticEvent] = []
    private(set) var lastProfileMessage: String?

    private(set) var deviceStatus = "未扫描本机描述文件"
    private(set) var deviceConnectionState: DeviceConnectionState = .unknown
    private(set) var deviceUDID: String?
    private(set) var installedProfiles: [InstalledProfileSnapshot] = []
    private(set) var discoveredApps: [ManagedAppTarget] = []
    private(set) var appIconImages: [String: Data] = [:]
    private(set) var deviceDisplayNames: [String: String] = [:]
    private(set) var customAppNames: [String: String] = UserDefaults.standard.dictionary(forKey: "strictRenewal.customAppNames") as? [String: String] ?? [:]
    private(set) var customAppSymbols: [String: String] = UserDefaults.standard.dictionary(forKey: "strictRenewal.customAppSymbols") as? [String: String] ?? [:]
    private(set) var renewalReports: [AppRenewalReport] = []
    private(set) var renewalProgressMessage: String?

    private let deviceManager = LocalDeviceManager()
    let reminderManager = ExpirationReminderManager()
    private(set) var reminderStatus: String?

    var pendingTwoFactor: TwoFactorPromptState?
    var submittingTwoFactor = false
    private var twoFactorContinuation: CheckedContinuation<TwoFactorResponse, any Error>?
    private var lastSubmittedChannel: (mode: String, phoneID: String?)?

    private static let remembered2FAModeKey = "strictRenewal.last2FAMode"
    private static let remembered2FAPhoneIDKey = "strictRenewal.last2FAPhoneID"

    private let diagnosticLog: DiagnosticLog = {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let logURL = docs?.appendingPathComponent("StrictRenewalDiagnosticLog.json")
        return DiagnosticLog(fileURL: logURL)
    }()

    private var currentBundleID: String {
        Bundle.main.bundleIdentifier ?? "com.sanjstudio.strictrenewal"
    }

    var appVersionDisplay: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.8.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0800"
        return "\(short) (\(build))"
    }

    private func makeCoordinator() throws -> AppleAuthCoordinator {
        guard let url = URL(string: serverURLText.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw AuthCoordinatorError.invalidConfiguration("无效的 Anisette 服务器地址")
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
        Task { [weak self] in
            await self?.scanLocalDeviceApps()
        }
    }

    func refreshPairingFilePresence() {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            hasPairingFile = false
            return
        }
        let pairingURL = docs.appendingPathComponent("ALTPairingFile.mobiledevicepairing")
        hasPairingFile = FileManager.default.fileExists(atPath: pairingURL.path)
    }

    func importSigningIdentity(from url: URL, passphrase: String) async {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let data = try Data(contentsOf: url)
            let store = SigningIdentityStore(service: currentBundleID)
            let loaded = try store.importAndStorePKCS12(data, passphrase: passphrase)
            loadedIdentity = loaded
            identityStatus = "已导入并验证身份：\(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)"
            identityImportMessage = "导入成功：\(loaded.commonName)"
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
            identityImportMessage = "导入失败：\(error.localizedDescription)"
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: false,
                summary: "PKCS#12 import failed: \(error.localizedDescription)"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
        }
    }

    func importPairingFile(from url: URL) async {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            pairingImportMessage = "无法访问 Documents 目录"
            return
        }
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        do {
            try LocalDeviceManager.installPairingFile(from: url, toDocuments: docs)
            hasPairingFile = true
            pairingImportMessage = "配对文件已验证并导入"
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: true,
                summary: "Imported and validated ALTPairingFile.mobiledevicepairing"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
            await scanLocalDeviceApps()
        } catch {
            pairingImportMessage = "配对文件无效：\(error.localizedDescription)"
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: false,
                summary: "Pairing file import failed: \(error.localizedDescription)"
            ))
            diagnosticEvents = await diagnosticLog.snapshot()
        }
    }

    func checkStoredIdentity() {
        let store = SigningIdentityStore(service: currentBundleID)
        do {
            let loaded = try store.loadExistingStoredIdentity(
                legacyServices: [currentBundleID, "com.SideStore.SideStore"]
            )
            loadedIdentity = loaded
            identityStatus = "已复用原身份：\(loaded.commonName) (SHA-256: \(loaded.certificateSHA256.prefix(12))…)"
        } catch {
            loadedIdentity = nil
            identityStatus = "原身份检查失败：\(error.localizedDescription)"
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
            anisetteStatus = "V3 完整预配及认证头生成成功（握手提示：\(prompt)）"
        } catch {
            anisetteStatus = "V3 测试失败：\(error.localizedDescription)"
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func resetAnisetteProvisioning() async {
        do {
            let coordinator = try makeCoordinator()
            try await coordinator.clearAnisetteProvisioning()
            anisetteStatus = "已重置 Anisette V3 预配状态（未触动签名身份）"
        } catch {
            anisetteStatus = "重置失败：\(error.localizedDescription)"
        }
    }

    func signIn() async {
        let trimmedID = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedID.isEmpty, !password.isEmpty else {
            authStatus = "请输入 Apple Account 和密码"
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
            authStatus = "登录成功并已持久化：\(session.account.appleID)"
            snapshot = try await coordinator.fetchDeveloperSnapshot(authSession: session)
            await scanLocalDeviceApps()
        } catch {
            pendingTwoFactor = nil
            submittingTwoFactor = false
            sessionState = .signedOut
            authStatus = "登录失败：\(error.localizedDescription)"
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func restorePersistedSession() async {
        let coordinator: AppleAuthCoordinator
        do {
            coordinator = try makeCoordinator()
        } catch {
            sessionState = .signedOut
            authStatus = "会话恢复失败：\(error.localizedDescription)"
            return
        }

        let restored: AuthSession?
        do {
            restored = try await coordinator.loadPersistedSession()
        } catch {
            sessionState = .signedOut
            authStatus = "读取本地会话失败：\(error.localizedDescription)"
            diagnosticEvents = await diagnosticLog.snapshot()
            return
        }

        guard let restored else {
            activeSession = nil
            sessionState = .signedOut
            authStatus = "未登录（无持久化会话）"
            diagnosticEvents = await diagnosticLog.snapshot()
            return
        }

        activeSession = restored
        sessionState = .restoring(restored.account.appleID)
        authStatus = "正在验证会话：\(restored.account.appleID)"

        do {
            snapshot = try await coordinator.fetchDeveloperSnapshot(authSession: restored)
            sessionState = .signedIn(restored.account.appleID)
            authStatus = "冷启动会话复用成功：\(restored.account.appleID)"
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
            authStatus = "会话验证失败：\(msg)"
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
            authStatus = "已退出登录（原签名身份保留）"
        } catch {
            authStatus = "退出失败：\(error.localizedDescription)"
        }
    }

    func scanLocalDeviceApps() async {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            deviceStatus = "无法访问 Documents 目录"
            return
        }
        guard let identity = loadedIdentity else {
            deviceStatus = "请先确认原开发签名身份可用"
            return
        }
        busy = true
        deviceConnectionState = .scanning
        defer { busy = false }
        do {
            let udid = try await deviceManager.ensureConnected(documentsDirectory: docs)
            let profiles = try await deviceManager.readInstalledProfiles(documentsDirectory: docs)
            deviceUDID = udid
            installedProfiles = profiles
            let teamID = snapshot?.teams.first?.identifier ?? profiles.first(where: { $0.bundleID == currentBundleID })?.teamID ?? ""
            var mergedNames = Dictionary(
                (snapshot?.appIDs ?? []).map { ($0.bundleIdentifier, $0.name) },
                uniquingKeysWith: { first, _ in first }
            )
            let initialTargets = LocalDeviceManager.discoverTargets(
                from: profiles,
                teamID: teamID,
                certificateSHA256: identity.certificateSHA256,
                deviceUDID: udid,
                selfBundleID: currentBundleID,
                portalAppNames: mergedNames,
                selfDisplayName: "Strict Renewal"
            )
            let targetBundleIDs = initialTargets.flatMap { [$0.bundleID] + $0.extensions.map(\.bundleID) }
            let fetchedNames = await deviceManager.fetchInstalledAppDisplayNames(bundleIDs: targetBundleIDs, documentsDirectory: docs)
            if !fetchedNames.isEmpty {
                deviceDisplayNames = fetchedNames
                for (bid, name) in fetchedNames {
                    mergedNames[bid] = name
                }
            }
            for (bid, custom) in customAppNames where !custom.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                mergedNames[bid] = custom
            }
            discoveredApps = LocalDeviceManager.discoverTargets(
                from: profiles,
                teamID: teamID,
                certificateSHA256: identity.certificateSHA256,
                deviceUDID: udid,
                selfBundleID: currentBundleID,
                portalAppNames: mergedNames,
                selfDisplayName: customAppNames[currentBundleID] ?? "Strict Renewal"
            )
            await loadAndFetchIcons(for: discoveredApps, documentsDirectory: docs)
            deviceConnectionState = .connected(appCount: discoveredApps.count, profileCount: profiles.count)
            deviceStatus = "已发现 \(discoveredApps.count) 个可续签应用（共 \(profiles.count) 份描述文件）"
            reminderStatus = await reminderManager.updateSchedule(for: discoveredApps)
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: true,
                summary: "Local scan OK: profiles=\(profiles.count) discovered=\(discoveredApps.count) icons=\(appIconImages.count)/\(discoveredApps.count) names=\(fetchedNames.count)"
            ))
        } catch {
            let msg = error.localizedDescription
            let lower = msg.lowercased()
            if lower.contains("vpn") || lower.contains("tunnel") || lower.contains("timed out") || lower.contains("connect") || lower.contains("socket") {
                deviceConnectionState = .vpnDisconnected(msg)
            } else {
                deviceConnectionState = .error(msg)
            }
            deviceStatus = "扫描失败：\(msg)"
            await diagnosticLog.record(RedactedDiagnosticEvent(
                stage: .profileCheck,
                succeeded: false,
                summary: "Local scan failed: \(msg)"
            ))
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func renewSingleApp(_ target: ManagedAppTarget) async {
        guard !busy else { return }
        guard let session = activeSession else {
            renewalProgressMessage = "续签失败：未登录 Apple Account。"
            return
        }
        guard let identity = loadedIdentity else {
            renewalProgressMessage = "续签失败：未检测到已存原开发签名身份。"
            return
        }
        guard let udid = deviceUDID else {
            renewalProgressMessage = "续签失败：未获取到本机 UDID，请先扫描本机描述文件。"
            return
        }
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            renewalProgressMessage = "续签失败：无法访问 Documents 目录。"
            return
        }

        busy = true
        renewalReports = []
        renewalProgressMessage = "正在核验签名身份…"
        await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: "User tapped renew for \(target.bundleID)"))
        defer { busy = false }

        do {
            let coordinator = try makeCoordinator()
            let activeSnapshot: DeveloperPortalSnapshot
            if let existing = snapshot {
                activeSnapshot = existing
            } else {
                renewalProgressMessage = "正在同步 Apple 开发者账号资源…"
                let fetched = try await coordinator.fetchDeveloperSnapshot(authSession: session)
                snapshot = fetched
                activeSnapshot = fetched
            }

            let engine = ProfileRenewalEngine(authCoordinator: coordinator, deviceManager: deviceManager, diagnosticLog: diagnosticLog)
            let report = try await engine.renewApp(
                target,
                authSession: session,
                snapshot: activeSnapshot,
                identity: identity,
                deviceUDID: udid,
                installedProfiles: installedProfiles,
                documentsDirectory: docs,
                onProgress: { [weak self] message in
                    Task { @MainActor in self?.renewalProgressMessage = message }
                }
            )
            renewalReports = [report]
            if report.allSucceeded {
                let latestExp = report.components.compactMap(\.newExpiration).max()
                renewalProgressMessage = "续签成功：\(target.bundleID)" + (latestExp.map { "（新到期：\($0.formatted(date: .abbreviated, time: .shortened))）" } ?? "")
            } else {
                let firstErr = report.components.first(where: { !$0.succeeded })?.errorMessage ?? "部分组件失败"
                renewalProgressMessage = "续签失败：\(firstErr)"
            }
            await scanLocalDeviceApps()
        } catch {
            let msg = "续签失败：\(error.localizedDescription)"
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
        guard !busy else { return }
        guard let session = activeSession else {
            renewalProgressMessage = "批量续签失败：未登录 Apple Account。"
            return
        }
        guard let identity = loadedIdentity else {
            renewalProgressMessage = "批量续签失败：未检测到已存原开发签名身份。"
            return
        }
        guard let udid = deviceUDID, !discoveredApps.isEmpty else {
            renewalProgressMessage = "批量续签失败：请先扫描本机已安装描述文件。"
            return
        }
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            renewalProgressMessage = "批量续签失败：无法访问 Documents 目录。"
            return
        }

        busy = true
        renewalReports = []
        renewalProgressMessage = "正在核验签名身份…"
        await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: true, summary: "User tapped batch renew (\(discoveredApps.count) apps)"))
        defer { busy = false }

        do {
            let coordinator = try makeCoordinator()
            let activeSnapshot: DeveloperPortalSnapshot
            if let existing = snapshot {
                activeSnapshot = existing
            } else {
                renewalProgressMessage = "正在同步 Apple 开发者账号资源…"
                let fetched = try await coordinator.fetchDeveloperSnapshot(authSession: session)
                snapshot = fetched
                activeSnapshot = fetched
            }

            let engine = ProfileRenewalEngine(authCoordinator: coordinator, deviceManager: deviceManager, diagnosticLog: diagnosticLog)
            let reports = await engine.renewAll(
                discoveredApps,
                authSession: session,
                snapshot: activeSnapshot,
                identity: identity,
                deviceUDID: udid,
                installedProfiles: installedProfiles,
                documentsDirectory: docs,
                onProgress: { [weak self] message in
                    Task { @MainActor in self?.renewalProgressMessage = message }
                }
            )
            renewalReports = reports
            let okCount = reports.filter(\.allSucceeded).count
            renewalProgressMessage = "批量续签完成：\(okCount)/\(reports.count) 个应用通过回读验证"
            await scanLocalDeviceApps()
        } catch {
            let msg = "批量续签失败：\(error.localizedDescription)"
            renewalProgressMessage = msg
            await diagnosticLog.record(RedactedDiagnosticEvent(stage: .profileCheck, succeeded: false, summary: "Batch renew failed: \(error.localizedDescription)"))
        }
        diagnosticEvents = await diagnosticLog.snapshot()
    }

    func refreshProfile(for appID: AppID) async {
        guard let session = activeSession, let snap = snapshot, let team = snap.teams.first else { return }
        guard let cert = snap.certificates.first else {
            lastProfileMessage = "服务器未找到现有开发证书，已停止（禁止自动创建证书）。"
            return
        }
        busy = true
        defer { busy = false }
        do {
            let coordinator = try makeCoordinator()
            let profile = try await coordinator.downloadOrUpdateProfile(
                for: appID,
                team: team,
                certificateID: cert.id ?? "",
                deviceIDs: snap.devices.compactMap(\.identifier),
                session: session.session
            )
            lastProfileMessage = "已获取 \(appID.bundleIdentifier) 描述文件，到期：\(profile.expirationDate.formatted(date: .abbreviated, time: .shortened))"
        } catch {
            lastProfileMessage = "获取描述文件失败：\(error.localizedDescription)"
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

        // Re-apply display names immediately
        if !installedProfiles.isEmpty, let identity = loadedIdentity, let udid = deviceUDID {
            let teamID = snapshot?.teams.first?.identifier ?? installedProfiles.first(where: { $0.bundleID == currentBundleID })?.teamID ?? ""
            var mergedNames = Dictionary(
                (snapshot?.appIDs ?? []).map { ($0.bundleIdentifier, $0.name) },
                uniquingKeysWith: { first, _ in first }
            )
            for (bid, name) in deviceDisplayNames { mergedNames[bid] = name }
            for (bid, custom) in customAppNames { mergedNames[bid] = custom }
            discoveredApps = LocalDeviceManager.discoverTargets(
                from: installedProfiles,
                teamID: teamID,
                certificateSHA256: identity.certificateSHA256,
                deviceUDID: udid,
                selfBundleID: currentBundleID,
                portalAppNames: mergedNames,
                selfDisplayName: customAppNames[currentBundleID] ?? "Strict Renewal"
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
        reminderStatus = await reminderManager.updateSchedule(for: discoveredApps)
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
