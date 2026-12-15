# Third-Party Notices

Strict Renewal incorporates or links against the following open-source projects. All original copyrights, license notices, and attribution requirements are preserved.

## 1. Minimuxer
- **Source**: `Packages/Minimuxer` (originally from SideStore / Minimuxer)
- **License**: GNU Affero General Public License v3.0 (AGPL-3.0)
- **Usage**: Local device communication (`idevice` / `usbmuxd` / `LocalDevVPN` loopback tunnel, installation proxy, and provisioning profile management).
- **License Text**: See [`LICENSE`](LICENSE).

## 2. SideSign
- **Source**: `Packages/SideSign` (by SideStore / contributors)
- **License**: GNU General Public License v3.0 (GPL-3.0)
- **Usage**: Apple Account SRP authentication, Anisette V3 client headers, and Developer Portal App ID / provisioning profile API calls.

## 3. AnisetteKit
- **Source**: `https://github.com/mahee96/AnisetteKit`
- **License**: See upstream repository license terms.
- **Usage**: Apple Anisette provisioning and one-time password generation support.

## 4. swift-crypto
- **Source**: `https://github.com/apple/swift-crypto`
- **License**: Apache License 2.0
- **Usage**: Cryptographic primitives on Apple platforms.

## 5. OpenSSL (Binary Framework bundled via Minimuxer)
- **License**: Apache License 2.0 / OpenSSL License
- **Usage**: TLS and cryptographic support required by `Minimuxer`.
