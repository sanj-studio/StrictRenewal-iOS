import StrictRenewalCore
import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    private enum ImportKind {
        case p12
        case pairing

        var allowedContentTypes: [UTType] {
            switch self {
            case .p12:
                var types: [UTType] = [.pkcs12]
                if let p12 = UTType(filenameExtension: "p12"), !types.contains(p12) {
                    types.append(p12)
                }
                if let pfx = UTType(filenameExtension: "pfx"), !types.contains(pfx) {
                    types.append(pfx)
                }
                return types
            case .pairing:
                return [.data, .propertyList, .xml, .json]
            }
        }
    }

    @Bindable var model: VerificationViewModel
    @State private var activeImportKind: ImportKind = .p12
    @State private var showingFileImporter = false
    @State private var pendingP12Data: Data?
    @State private var p12Passphrase = ""
    @State private var showingPassphrasePrompt = false

    var body: some View {
        NavigationStack {
            Form {
                languageSection
                accountSection
                identitySection
                deviceSection
                anisetteSection
                reminderSection
                diagnosticsSection
                aboutSection
            }
            .navigationTitle(L10n.tr("设置", "Settings"))
            .fileImporter(
                isPresented: $showingFileImporter,
                allowedContentTypes: activeImportKind.allowedContentTypes,
                allowsMultipleSelection: false
            ) { result in
                handleFileImportResult(result, kind: activeImportKind)
            }
            .alert(L10n.tr("输入 .p12 证书口令", "Enter .p12 Passphrase"), isPresented: $showingPassphrasePrompt) {
                SecureField(L10n.tr("证书口令", "Passphrase"), text: $p12Passphrase)
                Button(L10n.tr("取消", "Cancel"), role: .cancel) {
                    pendingP12Data = nil
                    p12Passphrase = ""
                }
                Button(L10n.tr("导入并验证", "Import & Verify")) {
                    if let data = pendingP12Data {
                        let pass = p12Passphrase
                        pendingP12Data = nil
                        p12Passphrase = ""
                        Task { await model.importSigningIdentity(data: data, passphrase: pass) }
                    }
                }
            } message: {
                Text(L10n.tr("私钥仅保存在本机钥匙串中，不启用云端同步。", "Your private key stays in local Keychain only with cloud sync disabled."))
            }
        }
    }

    private func handleFileImportResult(_ result: Result<[URL], any Error>, kind: ImportKind) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else {
                let message = L10n.tr("未选择任何文件。", "No file was selected.")
                switch kind {
                case .p12:
                    pendingP12Data = nil
                    Task { await model.recordIdentityImportFailure(message) }
                case .pairing:
                    Task { await model.recordPairingImportFailure(message) }
                }
                return
            }
            switch kind {
            case .p12:
                do {
                    let data = try SigningIdentityStore.readSecurityScopedPKCS12Data(from: url)
                    pendingP12Data = data
                    p12Passphrase = ""
                    showingPassphrasePrompt = true
                } catch {
                    pendingP12Data = nil
                    let message = L10n.tr(
                        "无法读取所选 .p12 文件：\(error.localizedDescription)",
                        "Unable to read selected .p12 file: \(error.localizedDescription)"
                    )
                    Task { await model.recordIdentityImportFailure(message) }
                }
            case .pairing:
                Task { await model.importPairingFile(from: url) }
            }
        case .failure(let error):
            let nsError = error as NSError
            if nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError {
                return
            }
            let message = L10n.tr(
                "选择文件失败：\(error.localizedDescription)",
                "File selection failed: \(error.localizedDescription)"
            )
            switch kind {
            case .p12:
                pendingP12Data = nil
                Task { await model.recordIdentityImportFailure(message) }
            case .pairing:
                Task { await model.recordPairingImportFailure(message) }
            }
        }
    }

    private var languageSection: some View {
        Section {
            Picker(L10n.tr("语言 / Language", "Language / 语言"), selection: $model.appLanguage) {
                ForEach(AppLanguage.allCases) { lang in
                    Text(lang.pickerTitle).tag(lang)
                }
            }
        } header: {
            Text(L10n.tr("界面语言", "Language"))
        }
    }

    private var accountSection: some View {
        Section {
            HStack {
                Label(L10n.tr("登录状态", "Account Status"), systemImage: "person.crop.circle")
                Spacer()
                Text(accountBadgeText)
                    .font(.subheadline)
                    .foregroundStyle(accountBadgeColor)
            }

            switch model.sessionState {
            case .restoring(let email):
                if let email {
                    LabeledContent(L10n.tr("Apple 账号", "Apple Account"), value: email)
                }
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(L10n.tr("正在验证已保存会话…", "Verifying persisted session…"))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            case .signedIn(let email):
                LabeledContent(L10n.tr("Apple 账号", "Apple Account"), value: email)
                Button(L10n.tr("验证会话有效性", "Verify Session")) {
                    Task { await model.restorePersistedSession() }
                }
                .disabled(model.busy)

                Button(L10n.tr("退出登录", "Sign Out"), role: .destructive) {
                    Task { await model.signOut() }
                }
                .disabled(model.busy)
            case .networkError(let email, let message):
                LabeledContent(L10n.tr("Apple 账号", "Apple Account"), value: email)
                Text(L10n.tr("网络或服务暂不可用（本地会话已保留）：\(message)", "Network unavailable (session preserved): \(message)"))
                    .font(.footnote)
                    .foregroundStyle(.orange)
                Button(L10n.tr("重试验证会话", "Retry Verification")) {
                    Task { await model.restorePersistedSession() }
                }
                .disabled(model.busy)
                Button(L10n.tr("退出登录", "Sign Out"), role: .destructive) {
                    Task { await model.signOut() }
                }
                .disabled(model.busy)
            case .sessionExpired, .signedOut, .signingIn:
                if case .sessionExpired = model.sessionState {
                    Text(L10n.tr("会话已过期，请重新输入密码验证以继续续签。", "Session expired. Please sign in again to continue renewing."))
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
                TextField("Apple Account", text: $model.appleID)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    .autocorrectionDisabled()
                SecureField(L10n.tr("密码", "Password"), text: $model.password)
                Button(L10n.tr("登录并保持会话", "Sign In & Save Session")) {
                    Task { await model.signIn() }
                }
                .disabled(model.busy)
            }
        } header: {
            Text("Apple Account")
        } footer: {
            Text(L10n.tr("会话凭据仅保存在本机钥匙串中，不启用云端同步。", "Session credentials stay in local Keychain only with cloud sync disabled."))
        }
    }

    private var identitySection: some View {
        Section {
            HStack {
                Label(L10n.tr("开发签名身份", "Signing Identity"), systemImage: "checkmark.seal")
                Spacer()
                Text(model.loadedIdentity != nil ? L10n.tr("已就绪", "Ready") : L10n.tr("未检测到", "Missing"))
                    .font(.subheadline)
                    .foregroundStyle(model.loadedIdentity != nil ? .green : .orange)
            }
            if let identity = model.loadedIdentity {
                LabeledContent(L10n.tr("证书名称", "Certificate"), value: identity.commonName)
                LabeledContent("SHA-256", value: "\(identity.certificateSHA256.prefix(16))…")
            } else {
                Text(model.identityStatus)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let msg = model.identityImportMessage {
                Text(msg)
                    .font(.footnote)
                    .foregroundStyle(model.identityImportSucceeded ? .green : .red)
            }
            Button(L10n.tr("导入开发签名身份 (.p12)", "Import Signing Identity (.p12)")) {
                activeImportKind = .p12
                showingFileImporter = true
            }
            .disabled(model.busy)
            Button(L10n.tr("重新检查钥匙串身份", "Re-check Keychain Identity")) {
                model.checkStoredIdentity()
            }
        } header: {
            Text(L10n.tr("开发签名身份", "Development Signing Identity"))
        } footer: {
            Text(L10n.tr("工具始终复用已有开发证书与私钥，不会自动创建、吊销或替换证书。", "Always reuses your existing development certificate and key without creating or revoking certificates."))
        }
    }

    private var deviceSection: some View {
        Section {
            LabeledContent(L10n.tr("连接状态", "Connection"), value: deviceStatusText)
            LabeledContent(L10n.tr("配对文件", "Pairing File"), value: model.hasPairingFile ? L10n.tr("已导入", "Imported") : L10n.tr("未导入", "Missing"))
            if let info = model.pairingInfo {
                HStack {
                    Text(L10n.tr("配对协议", "Pairing Protocol"))
                    Spacer()
                    Text(info.protocolKind.shortBadge)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            (info.protocolKind == .rppairing ? Color.blue : Color.orange).opacity(0.16)
                        )
                        .foregroundStyle(info.protocolKind == .rppairing ? .blue : .orange)
                        .clipShape(Capsule())
                }
                LabeledContent(
                    info.protocolKind == .rppairing
                        ? L10n.tr("配对标识", "Pairing ID")
                        : L10n.tr("配对 UDID", "Pairing UDID"),
                    value: info.identifierPrefix
                )
            }
            if let udid = model.deviceUDID {
                LabeledContent("UDID", value: "\(udid.prefix(12))…")
            }
            LabeledContent(L10n.tr("已读描述文件", "Profiles"), value: "\(model.installedProfiles.count)")
            if let msg = model.pairingImportMessage {
                Text(msg)
                    .font(.footnote)
                    .foregroundStyle(model.pairingImportSucceeded ? .green : .red)
            }
            Button(L10n.tr("导入配对文件 (.rppairing / .mobiledevicepairing / .json)", "Import Pairing File (.rppairing / .mobiledevicepairing / .json)")) {
                activeImportKind = .pairing
                showingFileImporter = true
            }
            .disabled(model.busy)

            Picker(L10n.tr("RemotePairing 端口", "RemotePairing Port"), selection: $model.remotePairingPortMode) {
                Text(L10n.tr("自动（Bonjour 发现）", "Auto (Bonjour)")).tag(RemotePairingPortMode.automatic)
                Text(L10n.tr("默认 (49152)", "Default (49152)")).tag(RemotePairingPortMode.defaultPort)
                Text(L10n.tr("手动覆盖", "Manual Override")).tag(RemotePairingPortMode.manualOverride)
            }

            if model.remotePairingPortMode == .automatic, let cachedPort = model.lastDiscoveredRemotePairingPort {
                LabeledContent(L10n.tr("最近发现端口", "Last Discovered Port"), value: "\(cachedPort)")
            }

            if model.remotePairingPortMode == .manualOverride {
                HStack(spacing: 8) {
                    TextField(L10n.tr("自定义端口 (1-65535)", "Custom Port (1-65535)"), text: $model.manualRemotePairingPortText)
                        .keyboardType(.numberPad)
                        .onSubmit {
                            model.applyManualRemotePairingPort()
                        }
                    Button(L10n.tr("应用", "Apply")) {
                        model.applyManualRemotePairingPort()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                if let err = model.manualPortValidationError {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }

            Text(L10n.tr(
                "支持导入 iOS 17+ .rppairing（XML/Binary Plist 或 JSON 自动转换）以及传统 .mobiledevicepairing（Lockdown），并请在 WireGuard（导入下方回环配置）或 LocalDevVPN 中开启本地隧道。",
                "Supports iOS 17+ .rppairing (XML/Binary Plist or JSON auto-converted) and legacy .mobiledevicepairing (Lockdown). Connect WireGuard (with the loopback config below) or LocalDevVPN before scanning."
            ))
            .font(.footnote)
            .foregroundStyle(.secondary)
            if let wgURL = WireGuardLoopbackConfig.exportTemporaryFileURL() {
                ShareLink(item: wgURL) {
                    Label(L10n.tr("导出 WireGuard 回环配置 (.conf)", "Export WireGuard Loopback (.conf)"), systemImage: "square.and.arrow.up")
                }
            }
            Button(L10n.tr("打开 WireGuard", "Open WireGuard")) {
                if let wgAppURL = URL(string: "wireguard://") {
                    UIApplication.shared.open(wgAppURL) { success in
                        if !success, let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(settingsURL)
                        }
                    }
                }
            }
            Button(L10n.tr("打开 LocalDevVPN", "Open LocalDevVPN")) {
                if let vpnURL = URL(string: "localdevvpn://") {
                    UIApplication.shared.open(vpnURL) { success in
                        if !success, let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(settingsURL)
                        }
                    }
                }
            }
            Button(L10n.tr("立即扫描本机设备", "Scan Local Device")) {
                Task { await model.scanLocalDeviceApps() }
            }
            .disabled(model.busy)
        } header: {
            Text(L10n.tr("设备配对与 LocalDevVPN", "Device Pairing & LocalDevVPN"))
        }
    }

    private var anisetteSection: some View {
        Section {
            TextField(L10n.tr("Anisette V3 服务地址", "Anisette V3 Server URL"), text: $model.serverURLText)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                .autocorrectionDisabled()
            Text(model.anisetteStatus)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button(L10n.tr("测试 V3 服务连通性", "Test V3 Connectivity")) {
                Task { await model.testAnisetteV3Handshake() }
            }
            .disabled(model.busy)
            Button(L10n.tr("重置 Anisette 预配状态", "Reset Anisette Provisioning"), role: .destructive) {
                Task { await model.resetAnisetteProvisioning() }
            }
            .disabled(model.busy)
        } header: {
            Text(L10n.tr("Anisette 服务配置", "Anisette Configuration"))
        }
    }

    private var reminderSection: some View {
        Section {
            Toggle(
                L10n.tr("开启到期提醒", "Expiration Reminders"),
                isOn: Binding(
                    get: { model.reminderManager.isEnabled },
                    set: { newValue in
                        model.reminderManager.isEnabled = newValue
                        Task { await model.updateReminders() }
                    }
                )
            )
            Picker(
                L10n.tr("提前提醒时间", "Remind Before"),
                selection: Binding(
                    get: { model.reminderManager.leadHours },
                    set: { newValue in
                        model.reminderManager.leadHours = newValue
                        Task { await model.updateReminders() }
                    }
                )
            ) {
                Text(L10n.tr("提前 12 小时", "12 hours")).tag(12)
                Text(L10n.tr("提前 24 小时", "24 hours")).tag(24)
                Text(L10n.tr("提前 48 小时", "48 hours")).tag(48)
                Text(L10n.tr("提前 72 小时", "72 hours")).tag(72)
            }
            .disabled(!model.reminderManager.isEnabled)

            if let status = model.reminderStatus {
                Text(status)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text(L10n.tr("到期提醒", "Expiration Reminders"))
        }
    }

    private var diagnosticsSection: some View {
        Section {
            NavigationLink {
                DiagnosticLogsView(model: model)
            } label: {
                HStack {
                    Label(L10n.tr("脱敏诊断日志", "Diagnostic Logs"), systemImage: "doc.text.magnifyingglass")
                    Spacer()
                    Text("\(model.diagnosticEvents.count)")
                        .foregroundStyle(.secondary)
                }
            }
            Button(role: .destructive) {
                Task { await model.clearDiagnosticLogs() }
            } label: {
                Label(L10n.tr("清空全部日志", "Clear All Logs"), systemImage: "trash")
            }
            .disabled(model.diagnosticEvents.isEmpty)
        } header: {
            Text(L10n.tr("诊断与排错", "Diagnostics"))
        } footer: {
            Text(L10n.tr("默认最多保留最近 200 条且不超过 7 天的脱敏记录，清理日志不影响登录状态与签名身份。", "Retains up to 200 redacted entries for 7 days. Clearing logs never affects sessions or signing identities."))
        }
    }

    private var aboutSection: some View {
        Section {
            if let repoURL = URL(string: "https://github.com/sanj-studio/StrictRenewal-iOS") {
                Link(destination: repoURL) {
                    Label(L10n.tr("GitHub 开源仓库", "GitHub Repository"), systemImage: "chevron.left.forwardslash.chevron.right")
                }
            }
            LabeledContent(L10n.tr("版本", "Version"), value: model.appVersionDisplay)
        } header: {
            Text(L10n.tr("关于 Strict Renewal", "About Strict Renewal"))
        }
    }

    private var accountBadgeText: String {
        switch model.sessionState {
        case .restoring: return L10n.tr("恢复中…", "Restoring…")
        case .signedOut: return L10n.tr("未登录", "Signed Out")
        case .signingIn: return L10n.tr("登录中…", "Signing In…")
        case .signedIn: return L10n.tr("已登录", "Signed In")
        case .networkError: return L10n.tr("网络异常", "Network Error")
        case .sessionExpired: return L10n.tr("会话已过期", "Session Expired")
        }
    }

    private var accountBadgeColor: Color {
        switch model.sessionState {
        case .signedIn: return .green
        case .restoring, .signingIn: return .blue
        case .networkError: return .orange
        case .sessionExpired: return .red
        case .signedOut: return .secondary
        }
    }

    private var deviceStatusText: String {
        switch model.deviceConnectionState {
        case .unknown: return L10n.tr("未检测", "Not Checked")
        case .scanning: return L10n.tr("扫描中…", "Scanning…")
        case .connected(let apps, _): return L10n.tr("已连接（\(apps) 个应用）", "Connected (\(apps) apps)")
        case .vpnDisconnected: return L10n.tr("LocalDevVPN 未连接", "VPN Disconnected")
        case .error: return L10n.tr("设备通信失败", "Communication Failed")
        }
    }
}

struct DiagnosticLogsView: View {
    @Bindable var model: VerificationViewModel
    @State private var exportedText = ""
    @State private var showCopiedAlert = false

    var body: some View {
        List {
            Section {
                if !exportedText.isEmpty {
                    ShareLink(item: exportedText) {
                        Label(L10n.tr("导出脱敏日志 (JSON)", "Export Redacted Logs (JSON)"), systemImage: "square.and.arrow.up")
                    }
                }
                Button {
                    Task {
                        let text = await model.exportDiagnosticLogsText()
                        UIPasteboard.general.string = text
                        exportedText = text
                        showCopiedAlert = true
                    }
                } label: {
                    Label(L10n.tr("复制全部日志", "Copy All Logs"), systemImage: "doc.on.doc")
                }
                .disabled(model.diagnosticEvents.isEmpty)

                Button(role: .destructive) {
                    Task {
                        await model.clearDiagnosticLogs()
                        exportedText = ""
                    }
                } label: {
                    Label(L10n.tr("清空全部日志", "Clear All Logs"), systemImage: "trash")
                }
                .disabled(model.diagnosticEvents.isEmpty)
            }

            Section(L10n.tr("最近记录（\(model.diagnosticEvents.count)）", "Recent Events (\(model.diagnosticEvents.count))")) {
                if model.diagnosticEvents.isEmpty {
                    Text(L10n.tr("暂无诊断日志", "No diagnostic logs"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(model.diagnosticEvents.reversed().enumerated()), id: \.offset) { _, event in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(event.stage.rawValue)
                                    .font(.caption.monospaced().weight(.semibold))
                                Spacer()
                                Text(event.succeeded ? "OK" : "FAIL")
                                    .font(.caption2.bold())
                                    .foregroundStyle(event.succeeded ? .green : .red)
                                Text(event.timestamp.formatted(date: .omitted, time: .shortened))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Text(event.summary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .navigationTitle(L10n.tr("诊断日志", "Diagnostic Logs"))
        .task {
            exportedText = await model.exportDiagnosticLogsText()
        }
        .alert(L10n.tr("已复制脱敏日志", "Redacted Logs Copied"), isPresented: $showCopiedAlert) {
            Button(L10n.tr("好", "OK"), role: .cancel) {}
        }
    }
}
