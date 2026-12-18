import SideSign
import StrictRenewalCore
import SwiftUI
import UIKit

struct ContentView: View {
    @State private var model = VerificationViewModel()
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            HomeView(model: model, onOpenSettings: { selectedTab = 1 })
                .tabItem {
                    Label(L10n.tr("续签", "Renew"), systemImage: "arrow.triangle.2.circlepath.circle")
                }
                .tag(0)

            SettingsView(model: model)
                .tabItem {
                    Label(L10n.tr("设置", "Settings"), systemImage: "gearshape")
                }
                .tag(1)
        }
        .id(model.appLanguage)
        .task {
            await model.startupChecks()
        }
        .sheet(item: Binding(
            get: { model.pendingTwoFactor },
            set: { if $0 == nil { model.submitTwoFactorResponse(.cancel) } }
        )) { item in
            TwoFactorPromptView(
                request: item.request,
                isSubmitting: model.submittingTwoFactor
            ) { response in
                model.submitTwoFactorResponse(response)
            }
        }
    }
}

private struct HomeView: View {
    @Bindable var model: VerificationViewModel
    let onOpenSettings: () -> Void
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedAppForDetail: ManagedAppTarget?
    @State private var didInitialAppear = false

    var body: some View {
        NavigationStack {
            List {
                compactStatusSection

                if !model.isInitialSetupComplete {
                    firstTimeSetupSection
                }

                if model.renewalProgressMessage != nil || !model.renewalReports.isEmpty {
                    progressAndResultSection
                }

                appsSection

                if !model.discoveredApps.isEmpty {
                    Section {
                        Button {
                            Task { await model.renewAllApps() }
                        } label: {
                            HStack(spacing: 8) {
                                if model.busy {
                                    ProgressView()
                                        .tint(.white)
                                        .controlSize(.small)
                                } else {
                                    Image(systemName: "arrow.triangle.2.circlepath")
                                }
                                Text(L10n.tr("一键全部续签（\(model.discoveredApps.count) 个应用）", "Renew All (\(model.discoveredApps.count))"))
                                    .font(.headline)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.blue)
                        .controlSize(.large)
                        .disabled(!model.canRenewConfirmedApps || model.activeSession == nil || model.loadedIdentity == nil)
                        .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                        .listRowBackground(Color.clear)
                    }
                }
            }
            .refreshable {
                await model.scanLocalDeviceApps()
            }
            .navigationTitle("Strict Renewal")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await model.scanLocalDeviceApps() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(model.busy)
                    .accessibilityLabel(L10n.tr("重新扫描", "Rescan"))
                }
            }
            .sheet(item: $selectedAppForDetail) { app in
                AppDetailSheet(app: app, model: model)
            }
            .onAppear {
                didInitialAppear = true
            }
            .onChange(of: scenePhase) { _, phase in
                guard didInitialAppear else { return }
                model.setDeviceForeground(phase == .active)
            }
        }
    }

    private var compactStatusSection: some View {
        Section {
            HStack(spacing: 10) {
                CompactStatusPill(
                    icon: "person.crop.circle.fill",
                    title: L10n.tr("账户", "Account"),
                    detail: accountShortLabel,
                    tint: accountTint
                )
                CompactStatusPill(
                    icon: "checkmark.seal.fill",
                    title: L10n.tr("身份", "Identity"),
                    detail: model.loadedIdentity != nil ? L10n.tr("就绪", "Ready") : L10n.tr("缺失", "Missing"),
                    tint: model.loadedIdentity != nil ? .green : .orange
                )
                CompactStatusPill(
                    icon: "iphone",
                    title: L10n.tr("设备", "Device"),
                    detail: deviceShortLabel,
                    tint: deviceTint
                )
            }
            .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            .listRowBackground(Color.clear)
        }
    }

    private var firstTimeSetupSection: some View {
        Section {
            SetupStepRow(
                done: model.loadedIdentity != nil,
                title: L10n.tr("1. 导入原开发签名身份 (.p12)", "1. Import Signing Identity (.p12)"),
                action: onOpenSettings
            )
            SetupStepRow(
                done: model.hasPairingFile,
                title: L10n.tr("2. 导入设备配对文件", "2. Import Device Pairing File"),
                action: onOpenSettings
            )
            SetupStepRow(
                done: model.activeSession != nil,
                title: L10n.tr("3. 登录 Apple Account 并开启 LocalDevVPN", "3. Sign in & Connect LocalDevVPN"),
                action: onOpenSettings
            )
        } header: {
            Text(L10n.tr("首次使用配置引导", "First-Time Setup"))
        }
    }

    private var progressAndResultSection: some View {
        Section {
            if let progress = model.renewalProgressMessage {
                HStack(spacing: 10) {
                    if model.busy {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: allReportsSucceeded ? "checkmark.circle.fill" : "info.circle.fill")
                            .foregroundStyle(allReportsSucceeded ? .green : .orange)
                    }
                    Text(progress)
                        .font(.subheadline)
                }
            }
            ForEach(model.renewalReports) { report in
                ForEach(report.components, id: \.bundleID) { comp in
                    HStack {
                        Image(systemName: comp.succeeded ? "checkmark.circle.fill" : "xmark.circle.fill")
                            .foregroundStyle(comp.succeeded ? .green : .red)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(comp.bundleID)
                                .font(.caption.monospaced())
                            if let exp = comp.newExpiration {
                                Text(L10n.tr("新到期：\(exp.formatted(date: .abbreviated, time: .shortened))", "Expires: \(exp.formatted(date: .abbreviated, time: .shortened))"))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            } else if let err = comp.errorMessage {
                                Text(err)
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                }
            }
        } header: {
            Text(L10n.tr("最近续签结果", "Recent Renewal"))
        }
    }

    private var appsSection: some View {
        Section {
            if !model.discoveredApps.isEmpty && !model.canRenewConfirmedApps && !model.busy {
                Text(L10n.tr("上次扫描结果 · 待核实", "Last scan · Verification pending"))
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
            if case .error(let message) = model.deviceConnectionState {
                Text(message).font(.footnote).foregroundStyle(.orange)
            }
            if case .vpnDisconnected = model.deviceConnectionState {
                Section {
                    VStack(alignment: .leading, spacing: 10) {
                        Label(
                            L10n.tr("需要开启 WireGuard 或 LocalDevVPN", "WireGuard or LocalDevVPN Required"),
                            systemImage: "network.badge.shield.half.filled"
                        )
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.orange)

                        Text(L10n.tr(
                            "1. 在 WireGuard 中开启 StrictRenewal-Loopback（或开启 LocalDevVPN）。\n2. 返回 Strict Renewal，应用将自动重新扫描。",
                            "1. Enable StrictRenewal-Loopback in WireGuard (or connect LocalDevVPN).\n2. Return to Strict Renewal to auto-scan your apps."
                        ))
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            Button {
                                openTunnelApp(scheme: "wireguard://")
                            } label: {
                                Label("WireGuard", systemImage: "arrow.up.forward.app")
                                    .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.orange)
                            .controlSize(.small)

                            Button {
                                openTunnelApp(scheme: "localdevvpn://")
                            } label: {
                                Text("LocalDevVPN")
                                    .font(.subheadline)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button {
                                Task { await model.scanLocalDeviceApps() }
                            } label: {
                                Text(L10n.tr("重扫", "Rescan"))
                                    .font(.subheadline)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(model.busy)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }

            if model.discoveredApps.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Text(emptyAppsHint)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if case .vpnDisconnected = model.deviceConnectionState {
                        EmptyView()
                    } else {
                        Button(L10n.tr("扫描本机应用", "Scan Installed Apps")) {
                            Task { await model.scanLocalDeviceApps() }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy)
                    }
                }
                .padding(.vertical, 6)
            } else {
                ForEach(model.discoveredApps) { app in
                    AppTargetRow(
                        app: app,
                        iconData: model.appIconImages[app.bundleID],
                        customSymbol: model.customAppSymbols[app.bundleID],
                        canRenew: model.canRenewConfirmedApps && model.activeSession != nil && model.loadedIdentity != nil,
                        onTapDetail: {
                            selectedAppForDetail = app
                        },
                        onRenew: {
                            Task { await model.renewSingleApp(app) }
                        }
                    )
                }
            }
        } header: {
            HStack {
                Text(L10n.tr("受管理应用", "Managed Apps"))
                Spacer()
                if !model.discoveredApps.isEmpty {
                    Text("\(model.discoveredApps.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var allReportsSucceeded: Bool {
        !model.renewalReports.isEmpty && model.renewalReports.allSatisfy(\.allSucceeded)
    }

    private var accountShortLabel: String {
        switch model.sessionState {
        case .restoring: return L10n.tr("恢复中", "Restoring")
        case .signedOut: return L10n.tr("未登录", "Signed Out")
        case .signingIn: return L10n.tr("登录中", "Signing In")
        case .signedIn: return L10n.tr("已登录", "Signed In")
        case .networkError: return L10n.tr("网络异常", "Network Error")
        case .sessionExpired: return L10n.tr("会话过期", "Expired")
        }
    }

    private var accountTint: Color {
        switch model.sessionState {
        case .signedIn: return .green
        case .restoring, .signingIn: return .blue
        case .networkError: return .orange
        case .sessionExpired: return .red
        case .signedOut: return .secondary
        }
    }

    private var deviceShortLabel: String {
        switch model.deviceConnectionState {
        case .unknown: return L10n.tr("未检测", "Idle")
        case .scanning: return L10n.tr("扫描中", "Scanning")
        case .connected: return L10n.tr("已连接", "Connected")
        case .vpnDisconnected: return L10n.tr("VPN断开", "No VPN")
        case .error: return L10n.tr("异常", "Error")
        }
    }

    private var deviceTint: Color {
        switch model.deviceConnectionState {
        case .connected: return .green
        case .vpnDisconnected, .error: return .orange
        case .unknown, .scanning: return .secondary
        }
    }

    private var emptyAppsHint: String {
        switch model.deviceConnectionState {
        case .vpnDisconnected:
            return L10n.tr("请先开启 WireGuard 或 LocalDevVPN，然后下拉刷新或点击右上角扫描。", "Connect WireGuard or LocalDevVPN first, then pull to refresh or tap Rescan.")
        case .error(let msg):
            return msg
        default:
            return L10n.tr("尚未发现可续签应用，请点击下方按钮扫描本机。", "No renewable apps discovered yet. Tap Scan below to inspect installed apps.")
        }
    }

    private func openTunnelApp(scheme: String) {
        if let vpnURL = URL(string: scheme) {
            UIApplication.shared.open(vpnURL) { success in
                if !success, let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                    UIApplication.shared.open(settingsURL)
                }
            }
        }
    }
}

private struct SetupStepRow: View {
    let done: Bool
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: done ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(done ? .green : .orange)
                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(done ? .secondary : .primary)
                Spacer()
                if !done {
                    Text(L10n.tr("去设置", "Configure"))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.blue)
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(done)
    }
}

private struct CompactStatusPill: View {
    let icon: String
    let title: String
    let detail: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.caption)
                    .foregroundStyle(tint)
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Text(detail)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint == .secondary ? .primary : tint)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

private struct AppIconBadge: View {
    let app: ManagedAppTarget
    let iconData: Data?
    let customSymbol: String?
    let tint: Color

    var body: some View {
        Group {
            if let iconData, let uiImage = UIImage(data: iconData) {
                Image(uiImage: uiImage)
                    .resizable()
                    .aspectRatio(contentMode: .fill)
                    .frame(width: 52, height: 52)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(Color.primary.opacity(0.08), lineWidth: 0.5)
                    )
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(tint.opacity(0.14))
                        .frame(width: 52, height: 52)
                    Image(systemName: customSymbol ?? (app.isSelfApp ? "arrow.triangle.2.circlepath.circle.fill" : "app.fill"))
                        .font(.title2)
                        .foregroundStyle(tint)
                }
            }
        }
    }
}

private struct AppTargetRow: View {
    let app: ManagedAppTarget
    let iconData: Data?
    let customSymbol: String?
    let canRenew: Bool
    let onTapDetail: () -> Void
    let onRenew: () -> Void

    var body: some View {
        let validity = L10n.remainingValidity(until: app.profileExpiration)
        HStack(spacing: 12) {
            Button(action: onTapDetail) {
                HStack(spacing: 12) {
                    AppIconBadge(
                        app: app,
                        iconData: iconData,
                        customSymbol: customSymbol,
                        tint: badgeColor(validity.level)
                    )

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(app.displayName)
                                .font(.headline)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            if app.isSelfApp {
                                Text(L10n.tr("自身", "Self"))
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.accentColor.opacity(0.14))
                                    .foregroundStyle(Color.accentColor)
                                    .clipShape(Capsule())
                            }
                        }

                        Text(validity.label)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(badgeColor(validity.level))

                        if let exp = app.profileExpiration {
                            Text(L10n.tr("到期：\(exp.formatted(date: .abbreviated, time: .shortened))", "Expires: \(exp.formatted(date: .abbreviated, time: .shortened))"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button(action: onRenew) {
                Text(L10n.tr("续签", "Renew"))
                    .font(.subheadline.weight(.semibold))
                    .frame(minWidth: 58)
            }
            .buttonStyle(.borderedProminent)
            .tint(.blue)
            .controlSize(.small)
            .disabled(!canRenew)
        }
        .padding(.vertical, 6)
    }

    private func badgeColor(_ urgency: ValidityUrgency) -> Color {
        switch urgency {
        case .normal: return .green
        case .warning: return .orange
        case .critical: return .red
        }
    }
}

private struct AppDetailSheet: View {
    let app: ManagedAppTarget
    @Bindable var model: VerificationViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var customName = ""
    @State private var customSymbol = ""

    private let symbolChoices = [
        "", "app.badge.checkmark.fill", "keyboard.fill", "location.fill",
        "arrow.triangle.2.circlepath.circle.fill", "shield.checkmark.fill", "star.fill"
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section(L10n.tr("应用信息", "App Info")) {
                    LabeledContent(L10n.tr("显示名称", "Display Name"), value: app.displayName)
                    LabeledContent("Bundle ID", value: app.bundleID)
                    LabeledContent("Team ID", value: app.teamID)
                    if let exp = app.profileExpiration {
                        LabeledContent(L10n.tr("描述文件到期", "Profile Expires"), value: exp.formatted(date: .abbreviated, time: .shortened))
                    }
                }

                if !app.extensions.isEmpty {
                    Section(L10n.tr("附属扩展（续签时自动同步处理）", "Extensions (Auto-Renewed)")) {
                        ForEach(app.extensions) { ext in
                            let extValidity = L10n.remainingValidity(until: ext.profileExpiration)
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(ext.displayName)
                                        .font(.subheadline.weight(.medium))
                                    Spacer()
                                    Text(extValidity.label)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                }
                                Text(ext.bundleID)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                if let exp = ext.profileExpiration {
                                    Text(L10n.tr("到期：\(exp.formatted(date: .abbreviated, time: .shortened))", "Expires: \(exp.formatted(date: .abbreviated, time: .shortened))"))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }

                Section {
                    TextField(L10n.tr("自定义名称（留空使用设备读取名称）", "Custom Name (blank = auto)"), text: $customName)
                    Picker(L10n.tr("备用图标样式（无系统图标时）", "Fallback Icon"), selection: $customSymbol) {
                        Text(L10n.tr("自动", "Auto")).tag("")
                        ForEach(symbolChoices.dropFirst(), id: \.self) { sym in
                            Label(sym, systemImage: sym).tag(sym)
                        }
                    }
                    Button(L10n.tr("保存自定义设置", "Save Appearance")) {
                        model.setCustomAppearance(bundleID: app.bundleID, customName: customName, customSymbol: customSymbol)
                        dismiss()
                    }
                } header: {
                    Text(L10n.tr("自定义外观", "Custom Appearance"))
                } footer: {
                    Text(L10n.tr("默认优先从本机读取真实应用名称与图标；如有需要可在此覆盖。", "By default, app names and icons are read directly from your device."))
                }
            }
            .navigationTitle(app.displayName)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.tr("完成", "Done")) { dismiss() }
                }
            }
            .onAppear {
                customName = model.customAppNames[app.bundleID] ?? ""
                customSymbol = model.customAppSymbols[app.bundleID] ?? ""
            }
        }
    }
}

private struct TwoFactorPromptView: View {
    let request: TwoFactorRequest
    let isSubmitting: Bool
    let onSubmit: (TwoFactorResponse) -> Void

    @State private var code = ""

    private var sanitizedCode: String {
        String(code.filter(\.isNumber).prefix(6))
    }

    private var codeSourceBanner: String {
        switch request {
        case .selectDeliveryMethod:
            return L10n.tr("请选择验证码接收方式", "Choose verification method")
        case .trustedDevice:
            return L10n.tr("当前验证码来源：受信任设备推送", "Source: Trusted Device")
        case .sms(let phones, let activeID, _):
            let matched = phones.first(where: { $0.id == activeID })?.number ?? "ID \(activeID)"
            return L10n.tr("当前验证码来源：短信验证码（\(matched)）", "Source: SMS (\(matched))")
        case .voice(let phones, let activeID, _):
            let matched = phones.first(where: { $0.id == activeID })?.number ?? "ID \(activeID)"
            return L10n.tr("当前验证码来源：语音验证码（\(matched)）", "Source: Voice Call (\(matched))")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                switch request {
                case .selectDeliveryMethod(_, let phones):
                    Section(L10n.tr("短信验证码（默认）", "SMS Verification (Default)")) {
                        if phones.isEmpty {
                            Button(L10n.tr("发送短信验证码（默认手机号）", "Send SMS Code (Default Phone)")) {
                                onSubmit(.requestSMS(phoneID: "1"))
                            }
                            .disabled(isSubmitting)
                        } else {
                            ForEach(phones) { phone in
                                Button(L10n.tr("发送短信验证码：\(phone.number)", "Send SMS: \(phone.number)")) {
                                    onSubmit(.requestSMS(phoneID: phone.id))
                                }
                                .disabled(isSubmitting)
                            }
                        }
                    }
                    Section(L10n.tr("其他方式", "Other Methods")) {
                        Button(L10n.tr("语音来电验证码（默认手机号）", "Voice Call Code")) {
                            onSubmit(.requestVoice(phoneID: phones.first?.id ?? "1"))
                        }
                        .disabled(isSubmitting)
                        Button(L10n.tr("受信任设备验证码", "Trusted Device Code")) {
                            onSubmit(.requestTrustedDevice)
                        }
                        .disabled(isSubmitting)
                    }
                case .trustedDevice(let phones, let error), .sms(let phones, _, let error), .voice(let phones, _, let error):
                    Section(L10n.tr("验证渠道", "Channel")) {
                        Text(codeSourceBanner)
                            .font(.subheadline.weight(.medium))
                    }
                    if let error {
                        Section {
                            Text(error)
                                .foregroundStyle(.red)
                                .font(.footnote)
                        }
                    }
                    Section(L10n.tr("输入 6 位验证码", "Enter 6-Digit Code")) {
                        TextField(L10n.tr("6 位数字验证码", "6-digit code"), text: $code)
                            .keyboardType(.numberPad)
                            .textContentType(.oneTimeCode)
                            .disabled(isSubmitting)
                            .onChange(of: code) { _, newValue in
                                let filtered = String(newValue.filter(\.isNumber).prefix(6))
                                if filtered != newValue { code = filtered }
                            }
                        Button {
                            onSubmit(.verificationCode(sanitizedCode))
                        } label: {
                            HStack {
                                if isSubmitting { ProgressView().controlSize(.small) }
                                Text(isSubmitting ? L10n.tr("正在提交验证…", "Submitting…") : L10n.tr("确认提交", "Submit"))
                            }
                        }
                        .disabled(isSubmitting || sanitizedCode.count != 6)
                    }
                    Section(L10n.tr("重发或切换方式", "Resend or Switch")) {
                        Button(L10n.tr("重新发送当前方式验证码", "Resend Code")) {
                            code = ""
                            switch request {
                            case .trustedDevice:
                                onSubmit(.resendTrustedDevice)
                            case .sms(_, let activeID, _):
                                onSubmit(.requestSMS(phoneID: activeID))
                            case .voice(_, let activeID, _):
                                onSubmit(.requestVoice(phoneID: activeID))
                            case .selectDeliveryMethod:
                                break
                            }
                        }
                        .disabled(isSubmitting)

                        if case .trustedDevice = request {
                            if phones.isEmpty {
                                Button(L10n.tr("改用短信验证码（默认手机号）", "Use SMS Instead")) {
                                    code = ""
                                    onSubmit(.requestSMS(phoneID: "1"))
                                }
                                .disabled(isSubmitting)
                            } else {
                                ForEach(phones) { phone in
                                    Button(L10n.tr("改用短信验证码：\(phone.number)", "Use SMS: \(phone.number)")) {
                                        code = ""
                                        onSubmit(.requestSMS(phoneID: phone.id))
                                    }
                                    .disabled(isSubmitting)
                                }
                            }
                        } else if case .sms(_, let activeID, _) = request {
                            Button(L10n.tr("改用语音来电验证码", "Use Voice Call Instead")) {
                                code = ""
                                onSubmit(.requestVoice(phoneID: activeID))
                            }
                            .disabled(isSubmitting)
                            Button(L10n.tr("改用受信任设备验证码", "Use Trusted Device Instead")) {
                                code = ""
                                onSubmit(.requestTrustedDevice)
                            }
                            .disabled(isSubmitting)
                        } else {
                            Button(L10n.tr("改用短信验证码", "Use SMS Instead")) {
                                code = ""
                                onSubmit(.requestSMS(phoneID: phones.first?.id ?? "1"))
                            }
                            .disabled(isSubmitting)
                            Button(L10n.tr("改用受信任设备验证码", "Use Trusted Device Instead")) {
                                code = ""
                                onSubmit(.requestTrustedDevice)
                            }
                            .disabled(isSubmitting)
                        }
                    }
                }
            }
            .interactiveDismissDisabled(isSubmitting)
            .navigationTitle(L10n.tr("Apple 双重认证", "Two-Factor Authentication"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.tr("取消", "Cancel")) { onSubmit(.cancel) }
                        .disabled(isSubmitting)
                }
            }
            .onChange(of: request) { _, _ in
                code = ""
            }
        }
    }
}
