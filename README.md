<p align="center">
  <img src="Assets.xcassets/AppIcon.appiconset/AppIcon.png" width="112" height="112" alt="Strict Renewal App Icon" />
</p>

<h1 align="center">Strict Renewal</h1>

<p align="center">
  <a href="README.zh-CN.md">中文说明</a> ·
  <a href="#first-time-installation">Installation</a> ·
  <a href="#localdevvpn--pairing-setup">LocalDevVPN Setup</a> ·
  <a href="#verified-scope--known-limitations">Verified Scope</a>
</p>

**Strict Renewal** is an independent, native Swift + SwiftUI iOS utility for renewing Apple developer-signed apps directly on your iPhone—no jailbreak required, and no Mac needed once initially installed.

## Features

- **Mac-Free On-Device Renewal**: After initial installation, renew your apps directly on iPhone even when your Mac is completely powered off.
- **Profile-Only Renewal**: Requests fresh provisioning profiles from Apple and installs them over `LocalDevVPN` without altering your app's original Team ID, Bundle ID, App Groups, Keychain Sharing, or app data.
- **Real App Names & Icons**: Reads installed app display names (`CFBundleDisplayName` / `CFBundleName` via `installation_proxy`) and home screen icons (`springboard_services`) directly from your device, with optional per-app custom appearance overrides.
- **Dynamic App & Extension Discovery**: Automatically discovers developer-signed apps and their extensions (such as Keyboard Extensions or Widgets) from installed provisioning profiles. Extensions are kept cleanly inside the App Detail sheet while automatically renewed together with their parent app.
- **Single & Batch Renewal**: Renew individual apps or all managed apps in one tap, with live stage feedback and post-install expiration readback verification.
- **Original Identity Preservation**: Reuses your existing development certificate and private key stored in the local iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, never synced to iCloud). Never automatically creates, revokes, or replaces certificates.
- **Native iOS UI**: Clean SwiftUI interface with Home & Settings tabs, instant in-app **Language** switcher (`System` / `English` / `简体中文`, defaulting unsupported system languages to English), system Dark Mode, expiration reminders, LocalDevVPN quick-launch & foreground auto-rescan, and redacted diagnostic logs (max 200 entries / 7 days).

## Architecture

- `Sources/StrictRenewalCore`: Core domain logic—Apple Account SRP + 2FA authentication (`AppleAuthCoordinator`), HTTP/1.1 ALPN Anisette V3 provider (`HTTP11AnisetteV3Provider`), Keychain signing identity store (`SigningIdentityStore`), local device profile discovery, display name & icon retrieval (`LocalDeviceManager`), renewal engine (`ProfileRenewalEngine`), and redacted rolling log (`DiagnosticLog`).
- `Sources/StrictRenewalApp`: Native SwiftUI iOS application (`HomeView`, `AppDetailSheet`, `SettingsView`, `DiagnosticLogsView`, `TwoFactorPromptView`, `ExpirationReminderManager`).
- `Packages/SideSign` & `Packages/Minimuxer`: Underlying Apple Developer Portal API and `LocalDevVPN` loopback device communication modules.

## First-Time Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/sanj-studio/StrictRenewal-iOS.git
   cd StrictRenewal-iOS
   ```
2. **Configure signing (do not commit personal IDs)**:
   Copy `Config/Signing.xcconfig.example` to `Config/Signing.xcconfig` (gitignored) or pass your signing parameters directly to `xcodebuild` (default public Bundle ID: `com.sanjstudio.strictrenewal`):
   ```bash
   xcodebuild -project StrictRenewal.xcodeproj \
     -scheme StrictRenewal \
     -configuration Release \
     -destination 'generic/platform=iOS' \
     SR_DEVELOPMENT_TEAM=YOUR_TEAM_ID \
     SR_PRODUCT_BUNDLE_ID=com.sanjstudio.strictrenewal \
     SR_CODE_SIGN_STYLE=Automatic
   ```
3. **Install onto your iPhone** via Xcode or `xcrun devicectl device install app`.

## Importing Your Original Development Identity

- Strict Renewal never auto-creates or revokes Apple development certificates.
- **New Users**: Open **Settings** → **Development Signing Identity** → **Import Signing Identity (.p12)**, select your `.p12` file, and enter its passphrase. Strict Renewal validates the certificate, checks private-key usability with a signing challenge, and stores it in local-only Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, cloud sync disabled).
- **Existing Users**: Compatible identities already stored in your Keychain access group are automatically reused on launch.

## LocalDevVPN & Pairing Setup

On-device provisioning profile inspection and installation require a local loopback tunnel (Apple restricts `NEPacketTunnelProvider` to paid Developer accounts, so Strict Renewal relies on an external loopback tunnel app without consuming your free App ID quota):

> [!IMPORTANT]
> **LocalDevVPN App Store Status**: Apple has removed **LocalDevVPN** (`jkcoxson/LocalDevVPN`) from the App Store.
> - **Previously downloaded**: You can still redownload it from **App Store → Account → Apps / Purchased**.
> - **Paid Developer account**: You can build and sideload `jkcoxson/LocalDevVPN` directly from source/GitHub Actions.
> - **WireGuard (`Loopback.conf`) Feasibility (Not Yet Verified on iOS 26.2)**: `Minimuxer` generically scans IPv4 `utun` interfaces (`DeviceConnectionManager`), so it is not hardcoded to LocalDevVPN. However, the App Store **WireGuard** client does not include an internal `NEPacketTunnelProvider` loopback proxy (unlike `LocalDevVPN`/`StosVPN`), has known cellular-data / Wi-Fi-only limitations on iOS 17.4+, and **has not yet been verified on iOS 26.2**.
> - **Other Community Tunneling Apps**: Tools such as **StikDebug** or **StosVPN** (availability varies by App Store region) are used in `SideStore` / `SideInstaller` / `iLoaderX` ecosystems, though only **LocalDevVPN** is currently verified on iOS 26.2 in this repository.

1. Open **Settings** → **Device Pairing & LocalDevVPN** → **Import Pairing File**, and select your `ALTPairingFile.mobiledevicepairing` file (Strict Renewal validates the plist structure before saving).
2. Ensure your local loopback tunnel (**LocalDevVPN** if available) is installed and connected.
3. On first launch, the **First-Time Setup** checklist on Home tracks `.p12` import, pairing file import, and Apple Account sign-in; once configured, the checklist hides automatically.
4. When Strict Renewal detects that the tunnel is disconnected, tap **Open LocalDevVPN**, enable the tunnel, and return to Strict Renewal—it will automatically rescan your device.

## On-Device Renewal Workflow

1. Enable **LocalDevVPN**.
2. Open **Strict Renewal** → **Settings** → sign in with your **Apple Account** (supports SMS, Voice Call, and Trusted Device 2FA; sessions are persisted securely in Keychain, and transient network errors preserve your saved session).
3. Return to the **Renew** tab to view all discovered apps, remaining validity, and exact expiration dates (tap an app row to view its Bundle ID and extensions).
4. Tap **Renew** on a specific app or **Renew All**. Strict Renewal verifies your identity, requests updated provisioning profiles, installs them locally, and reads back the actual installed profile expiration date.

## Apple Free Developer Account Limitations

If you use a free Personal Team Apple Account:
- Provisioning profiles are valid for **7 days**.
- Apple enforces a rolling limit of **3 active sideloaded/development apps** per device and **10 App ID registrations per 7 days**.
- Extensions (e.g., Keyboard Extensions) count toward your App ID quota.

## Verified Scope & Known Limitations

- **Verified on iPhone 17 Pro Max (iOS 26.2)**:
  - Apple Account SRP + SMS 2FA login and cold-start session reuse (`client_info_sync` HTTP 200).
  - Original Keychain signing identity reuse across cold starts.
  - Dynamic discovery of 3 apps + nested keyboard extension, real `CFBundleDisplayName` / `CFBundleName` resolution, and `springboard_services` icon retrieval (`3/3`).
  - On-device single-app self-renewal with post-install profile expiration readback.
  - Diagnostic log clearing (`clear()`) and `LocalDevVPN` disconnected detection (`NoVPN` / `DeviceEndpointNotInitialized`).
- **Pending Full Interactive Regression**:
  - End-to-end **Renew All** batch run on `0.8.3` with `LocalDevVPN` connected (the underlying `ProfileRenewalEngine.renewAll` shares the verified `renewApp` path).
- **Network Dependency**: Requires internet access for Apple Developer Portal requests and an active `LocalDevVPN` tunnel for local profile installation.

## License & Third-Party Notices

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** due to its linkage with `Minimuxer` (AGPL-3.0) and `SideSign` (GPL-3.0). See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for full details.
