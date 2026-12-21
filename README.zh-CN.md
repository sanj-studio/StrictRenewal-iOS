<p align="center">
  <img src="Assets.xcassets/AppIcon.appiconset/AppIcon.png" width="112" height="112" alt="Strict Renewal App Icon" />
</p>

<h1 align="center">Strict Renewal</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="#首次安装教程">安装教程</a> ·
  <a href="#localdevvpn-配置与替代方案说明">LocalDevVPN 配置</a> ·
  <a href="#已验证范围与已知限制">已验证范围</a>
</p>

**Strict Renewal** 是一款独立开发的原生 Swift + SwiftUI iOS 应用续签工具，用于在无需越狱、Mac 完全关机的情况下，直接在手机端完成 Apple 开发者签名应用的独立续签。

## 功能特点

- **Mac 关机独立续签**：首次安装后，无需连接电脑，直接在 iPhone 上完成应用续签。
- **仅更新描述文件**：通过 Apple 开发者接口申请新描述文件并经由 `LocalDevVPN` 本地安装，完整保留原应用的 Team ID、Bundle ID、App Groups、Keychain Sharing 及全部应用数据。
- **真实应用名称与图标**：直接通过本机设备接口读取已安装应用的 `CFBundleDisplayName` / `CFBundleName`（`installation_proxy`）与真实桌面图标（`springboard_services`），并支持在详情页自定义外观。
- **应用与扩展识别**会将描述文件与已安装应用逐一匹配。仅有残留描述文件的应用不会出现在续签列表中。扩展显示在主应用详情页，随主应用一起续签。
- **单独续签与一键全部续签**：支持单个应用续签及一键全部续签，提供实时进度反馈与安装后有效期回读校验。
- **原开发身份安全复用**：仅从本机钥匙串读取并复用已有开发证书与私钥（禁止云端同步），绝不自动创建、吊销或替换证书。
- **原生 iOS 界面**：简洁的原生 SwiftUI 双标签页（续签 / 设置），支持设置页即时切换界面语言（`跟随系统 / System`、`English`、`简体中文`，不支持的系统语言默认英文）、系统深色模式、本地到期提醒、`LocalDevVPN` 一键跳转与返回自动重扫，以及脱敏诊断日志（最多保留 200 条且不超过 7 天）。

## 架构说明

- `Sources/StrictRenewalCore`：核心模块，包含 Apple Account SRP + 双重认证（`AppleAuthCoordinator`）、HTTP/1.1 ALPN Anisette V3 客户端（`HTTP11AnisetteV3Provider`）、钥匙串签名身份存储（`SigningIdentityStore`）、本机设备通信与真实名称/图标读取（`LocalDeviceManager`）、续签引擎（`ProfileRenewalEngine`）及脱敏日志（`DiagnosticLog`）。
- `Sources/StrictRenewalApp`：原生 SwiftUI 界面（`HomeView`、`AppDetailSheet`、`SettingsView`、`DiagnosticLogsView`、`TwoFactorPromptView`、`ExpirationReminderManager`）。
- `Packages/SideSign` 与 `Packages/Minimuxer`：底层 Apple 接口与 `LocalDevVPN` 本地设备通信依赖。

## 首次安装教程

1. **克隆仓库**：
   ```bash
   git clone https://github.com/sanj-studio/StrictRenewal-iOS.git
   cd StrictRenewal-iOS
   ```
2. **配置签名参数（切勿提交个人敏感信息）**：
   复制 `Config/Signing.xcconfig.example` 为 `Config/Signing.xcconfig`（已在 `.gitignore` 中忽略），或通过 `xcodebuild` 命令行传入参数（公开默认 Bundle ID 为 `com.sanj.strictrenewal`）：
   ```bash
   xcodebuild -project StrictRenewal.xcodeproj \
     -scheme StrictRenewal \
     -configuration Release \
     -destination 'generic/platform=iOS' \
     SR_DEVELOPMENT_TEAM=YOUR_TEAM_ID \
     SR_PRODUCT_BUNDLE_ID=com.sanj.strictrenewal \
     SR_CODE_SIGN_STYLE=Automatic
   ```
3. 通过 Xcode 或 `xcrun devicectl device install app` 安装至 iPhone。

## 原开发身份导入说明

- Strict Renewal 不会自动创建或吊销任何开发证书。
- **新用户**：打开 **设置** → **开发签名身份** → **导入开发签名身份 (.p12)**，选择加密 `.p12` 文件并输入证书口令。工具会校验证书与私钥随机签名挑战，并以仅限本机访问、禁止云端同步的方式写入钥匙串。
- **老用户**：同钥匙串访问组内已保存的兼容原身份将在冷启动时自动复用，无需重新导入。

## LocalDevVPN 配置与替代方案说明

手机端读取与安装描述文件依赖本地回环隧道（Apple 将 `NEPacketTunnelProvider` 限制为付费开发者权限，因此需搭配外部本地隧道应用，避免占用免费账号的 App ID 配额）：

> [!IMPORTANT]
> **LocalDevVPN 下架说明与替代方案评估**：Apple 已将 **LocalDevVPN**（`jkcoxson/LocalDevVPN`）从 App Store 下架。
> - **曾下载过该应用**：仍可在 **App Store → 右上角头像 → App / 已购项目** 中重新下载。
> - **拥有付费开发者账号**：可从 `jkcoxson/LocalDevVPN` 源码或 GitHub Actions 自行编译签名安装。
> - **WireGuard 实验选项**。在设置中导出 `StrictRenewal-Loopback.conf`，导入 WireGuard 并开启隧道，再返回 Strict Renewal。配置使用 Minimuxer 的公开测试密钥，端点为 `127.0.0.1:51820`。这些密钥仅供本机回环使用，切勿用于私人 VPN。
> - **其他社区隧道工具**：如 **StikDebug**、**StosVPN**（可用性随 App Store 地区及审核策略变化，常见于 `SideStore` / `SideInstaller` / `iLoaderX` 生态），目前本仓库仅在 iOS 26.2 真机上完整验证过 **LocalDevVPN**。

1. 打开 **设置** → **设备配对与 LocalDevVPN** → **导入配对文件**，选择 `.mobiledevicepairing`（Lockdown）或 `.rppairing`（RemotePairing）配对文件。工具会先校验文件结构再保存，支持运行期热切换与 `_remotepairing._tcp` Bonjour 端口自动发现。
2. 确保本地回环隧道（如已安装的 **LocalDevVPN**）处于开启状态。
3. 首次使用时，首页会展示「首次使用配置引导」清单（`.p12` 导入、配对文件导入、Apple Account 登录），全部就绪后自动隐藏。
4. 当检测到本地隧道未连接时，可点击 **打开 LocalDevVPN** 开启隧道，切回 Strict Renewal 后会自动重新扫描本机设备。

## 手机独立续签教程

1. 开启 **LocalDevVPN**。
2. 打开 **Strict Renewal** → 进入 **设置** 页登录 **Apple Account**（支持短信验证码、语音来电及受信任设备验证；会话安全持久化在钥匙串中，遇到临时网络异常会保留已登录会话）。
3. 切换回 **续签** 页，查看动态识别到的应用、剩余有效期与到期时间（点击应用行可进入详情页查看 Bundle ID 与附属扩展）。
4. 点击单个应用右侧的 **续签** 或底部的 **一键全部续签**。工具会依次完成身份核验、申请描述文件、本地安装并回读校验新的实际到期时间。

## Apple 免费签名限制说明

如使用免费个人开发者账号（Personal Team）：
- 描述文件有效期为 **7 天**。
- Apple 限制每台设备同时最多激活 **3 个**开发签名应用，且每 7 天最多注册 **10 个 App ID**。
- 主应用附带的扩展（如键盘扩展）同样会占用 App ID 配额。

## 已验证范围与已知限制

- **0.8.14（0814）**：包含 IPv4 `utun` 隧道口径对齐与纯蜂窝 `ECONNREFUSED` 友好提示、RemotePairing（`.rppairing`）与 Bonjour 端口自动发现及热切换、UDID 规范化匹配与按 Team 刷新快照/安全设备注册兜底、精简首页续签结果卡片、公开默认 Bundle ID 迁移至 `com.sanj.strictrenewal`，以及统一设置页文件选择器与 `.p12` 安全作用域立即预读。已在 iOS 26.2（Wi-Fi + LocalDevVPN）验证，且 30 项离线核心单测全部通过。
- **此前版本在 iPhone 17 Pro Max（iOS 26.2）上的验证结果**
  - Apple Account SRP + 短信双重认证登录及冷启动会话复用（`client_info_sync` HTTP 200）。
  - 连续冷启动原开发签名身份安全复用。
  - 动态识别 3 个主应用及键盘扩展，真实读取 `CFBundleDisplayName` / `CFBundleName` 与 `springboard_services` 图标（`3/3`）。
  - 手机独立单个应用续签及安装后有效期回读校验。
  - 诊断日志清空与 `LocalDevVPN` 未连接状态识别（`NoVPN` / `DeviceEndpointNotInitialized`）。
- **待真机完整回归项**：
  - 在真机上验证本版的 WireGuard 本地回环和「一键全部续签」。
- **网络要求**。向 Apple 申请描述文件需要联网，安装描述文件需要可用的本地设备隧道。此前已验证 LocalDevVPN。

## 开源许可与第三方声明

因链接了 `Minimuxer`（AGPL-3.0）与 `SideSign`（GPL-3.0），本项目遵循 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源。完整协议与第三方声明见 [`LICENSE`](LICENSE) 和 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
