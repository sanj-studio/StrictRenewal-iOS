import Crypto
import Foundation
@preconcurrency import Security

public struct LoadedSigningIdentity: Sendable {
    public let certificateSHA256: String
    public let commonName: String
    public let serialNumber: String
    public let identity: SecIdentity

    public init(certificateSHA256: String, commonName: String, serialNumber: String, identity: SecIdentity) {
        self.certificateSHA256 = certificateSHA256
        self.commonName = commonName
        self.serialNumber = serialNumber
        self.identity = identity
    }
}

public enum IdentityStoreError: Error, LocalizedError, Equatable, Sendable {
    case emptyPKCS12File
    case invalidPKCS12(OSStatus)
    case missingIdentityInPKCS12
    case certificateFingerprintMismatch(expected: String, actual: String)
    case missingPublicKey
    case signingChallengeFailed
    case keychainError(OSStatus)
    case noStoredIdentity(String)
    case identityDecodeFailed(String)

    public var errorDescription: String? {
        switch self {
        case .emptyPKCS12File: CoreL10n.tr("所选 .p12 文件为空，无法导入。", "Selected .p12 file is empty and cannot be imported.")
        case .invalidPKCS12(let status): CoreL10n.tr("PKCS#12 解密失败或格式无效（OSStatus: \(status)）。", "PKCS#12 decryption failed or invalid format (OSStatus: \(status)).")
        case .missingIdentityInPKCS12: CoreL10n.tr("导入文件不包含有效的签名证书与私钥。", "Imported file does not contain a valid certificate and private key.")
        case .certificateFingerprintMismatch(let expected, let actual):
            CoreL10n.tr("证书 SHA-256 指纹不匹配（预期 \(expected.prefix(12))…，实际 \(actual.prefix(12))…）；已中止操作。", "Certificate SHA-256 mismatch (expected \(expected.prefix(12))…, got \(actual.prefix(12))…); aborted.")
        case .missingPublicKey: CoreL10n.tr("无法从证书提取公钥以验证私钥匹配。", "Unable to extract public key from certificate.")
        case .signingChallengeFailed: CoreL10n.tr("私钥随机签名挑战验证失败。", "Private-key signing challenge failed.")
        case .keychainError(let status): CoreL10n.tr("钥匙串访问失败（OSStatus: \(status)）。", "Keychain access failed (OSStatus: \(status)).")
        case .noStoredIdentity(let detail): CoreL10n.tr("未找到已保存的原开发签名身份（\(detail)）。", "No stored development signing identity found (\(detail)).")
        case .identityDecodeFailed(let detail): CoreL10n.tr("已找到钥匙串条目但解码失败（\(detail)）。", "Found Keychain item but decoding failed (\(detail)).")
        }
    }
}

/// Local-only, non-syncable Keychain blob store (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
public struct LocalKeychainBlobStore: Sendable {
    public let service: String
    public let accessGroup: String?

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func readData(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw IdentityStoreError.keychainError(status) }
        return result as? Data
    }

    public func writeData(_ data: Data, account: String) throws {
        let query = baseQuery(account: account)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw IdentityStoreError.keychainError(addStatus) }
        } else if updateStatus != errSecSuccess {
            throw IdentityStoreError.keychainError(updateStatus)
        }
    }

    public func delete(account: String) throws {
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw IdentityStoreError.keychainError(status)
        }
    }

    public func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}

/// Manages existing development certificates and private keys in a local-only,
/// non-syncable Keychain namespace. Never creates, revokes, or replaces certificates.
public struct SigningIdentityStore: Sendable {
    private struct StoredPKCS12Record: Codable {
        let p12: Data
        let password: String
    }

    public let service: String
    public let accessGroup: String?

    private static let legacyActiveAccount = "strictRenewal.activeIdentity.v2"
    private static let legacyIdentityPrefix = "strictRenewal.identity.v2."

    public init(service: String = "com.strictrenewal.identity", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    /// Reuses an existing development identity already stored in the app's Keychain
    /// (checking both the current service and Build 0702's `com.SideStore.SideStore` service),
    /// without re-exporting the private key, and reports exact OSStatus per probe.
    public func loadExistingStoredIdentity(
        legacyServices: [String],
        expectedSHA256: String? = nil
    ) throws -> LoadedSigningIdentity {
        var diagnostics: [String] = []
        for candidateService in legacyServices {
            let store = LocalKeychainBlobStore(service: candidateService, accessGroup: accessGroup)
            do {
                guard let serialData = try store.readData(account: Self.legacyActiveAccount) else {
                    diagnostics.append("service=\(candidateService) active=errSecItemNotFound(-25300)")
                    continue
                }
                guard let serial = String(data: serialData, encoding: .utf8), !serial.isEmpty else {
                    throw IdentityStoreError.identityDecodeFailed("service=\(candidateService) active serial UTF-8 invalid")
                }
                guard let recordData = try store.readData(account: Self.legacyIdentityPrefix + serial) else {
                    diagnostics.append("service=\(candidateService) record(\(serial))=errSecItemNotFound(-25300)")
                    continue
                }
                let record: StoredPKCS12Record
                do {
                    record = try JSONDecoder().decode(StoredPKCS12Record.self, from: recordData)
                } catch {
                    throw IdentityStoreError.identityDecodeFailed("JSON decode: \(error.localizedDescription)")
                }
                let extracted = try verifyAndExtractPKCS12(
                    record.p12,
                    passphrase: record.password,
                    expectedSHA256: expectedSHA256
                )
                let commonName = (SecCertificateCopySubjectSummary(extracted.certificate) as String?) ?? serial
                return LoadedSigningIdentity(
                    certificateSHA256: extracted.certificateSHA256,
                    commonName: commonName,
                    serialNumber: serial,
                    identity: extracted.identity
                )
            } catch let error as IdentityStoreError {
                switch error {
                case .keychainError(let status):
                    diagnostics.append("service=\(candidateService) OSStatus=\(status)")
                default:
                    throw error
                }
            }
        }
        throw IdentityStoreError.noStoredIdentity(diagnostics.joined(separator: "; "))
    }

    /// Reads raw PKCS#12 bytes immediately within the URL's security-scoped resource
    /// lifetime so callers can safely prompt for a passphrase after the scope closes.
    public static func readSecurityScopedPKCS12Data(from url: URL) throws -> Data {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        let data = try Data(contentsOf: url)
        guard !data.isEmpty else {
            throw IdentityStoreError.emptyPKCS12File
        }
        return data
    }

    /// Validates an encrypted PKCS#12 payload with `verifyAndExtractPKCS12` (including
    /// a private-key signing challenge) and stores it in local-only, non-syncable Keychain.
    @discardableResult
    public func importAndStorePKCS12(
        _ pkcs12Data: Data,
        passphrase: String,
        expectedSHA256: String? = nil
    ) throws -> LoadedSigningIdentity {
        let extracted = try verifyAndExtractPKCS12(
            pkcs12Data,
            passphrase: passphrase,
            expectedSHA256: expectedSHA256
        )
        let serial: String
        if let serialData = SecCertificateCopySerialNumberData(extracted.certificate, nil) as Data?, !serialData.isEmpty {
            serial = serialData.map { String(format: "%02x", $0) }.joined()
        } else {
            serial = String(extracted.certificateSHA256.prefix(16))
        }
        let recordData = try JSONEncoder().encode(StoredPKCS12Record(p12: pkcs12Data, password: passphrase))
        let store = LocalKeychainBlobStore(service: service, accessGroup: accessGroup)
        try store.writeData(recordData, account: Self.legacyIdentityPrefix + serial)
        try store.writeData(Data(serial.utf8), account: Self.legacyActiveAccount)
        let commonName = (SecCertificateCopySubjectSummary(extracted.certificate) as String?) ?? serial
        return LoadedSigningIdentity(
            certificateSHA256: extracted.certificateSHA256,
            commonName: commonName,
            serialNumber: serial,
            identity: extracted.identity
        )
    }

    /// Imports an encrypted PKCS#12 payload, verifies its SHA-256 certificate fingerprint
    /// (if `expectedSHA256` is provided), and runs a random signing challenge to prove
    /// private-key usability before returning the verified identity.
    public func verifyAndExtractPKCS12(
        _ pkcs12Data: Data,
        passphrase: String,
        expectedSHA256: String? = nil
    ) throws -> (identity: SecIdentity, certificate: SecCertificate, certificateSHA256: String) {
        let options: [String: Any] = [kSecImportExportPassphrase as String: passphrase]
        var rawItems: CFArray?
        let status = SecPKCS12Import(pkcs12Data as CFData, options as CFDictionary, &rawItems)
        guard status == errSecSuccess else {
            throw IdentityStoreError.invalidPKCS12(status)
        }
        guard let items = rawItems as? [[String: Any]],
              let first = items.first,
              let identityAny = first[kSecImportItemIdentity as String] else {
            throw IdentityStoreError.missingIdentityInPKCS12
        }
        let identity = identityAny as! SecIdentity

        var certRef: SecCertificate?
        let certStatus = SecIdentityCopyCertificate(identity, &certRef)
        guard certStatus == errSecSuccess, let certificate = certRef else {
            throw IdentityStoreError.keychainError(certStatus)
        }

        let der = SecCertificateCopyData(certificate) as Data
        let actualSHA256 = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        if let expected = expectedSHA256?.lowercased(), expected != actualSHA256 {
            throw IdentityStoreError.certificateFingerprintMismatch(expected: expected, actual: actualSHA256)
        }

        try verifyRandomChallenge(identity: identity, certificate: certificate)
        return (identity, certificate, actualSHA256)
    }

    /// Executes a 32-byte random-challenge signature and verifies it with the certificate's public key.
    public func verifyRandomChallenge(identity: SecIdentity, certificate: SecCertificate) throws {
        var privateKeyRef: SecKey?
        let keyStatus = SecIdentityCopyPrivateKey(identity, &privateKeyRef)
        guard keyStatus == errSecSuccess, let privateKey = privateKeyRef else {
            throw IdentityStoreError.keychainError(keyStatus)
        }
        guard let publicKey = SecCertificateCopyKey(certificate) else {
            throw IdentityStoreError.missingPublicKey
        }

        var challengeBytes = [UInt8](repeating: 0, count: 32)
        let rngStatus = SecRandomCopyBytes(kSecRandomDefault, challengeBytes.count, &challengeBytes)
        guard rngStatus == errSecSuccess else {
            throw IdentityStoreError.signingChallengeFailed
        }
        let challenge = Data(challengeBytes)

        let algorithm: SecKeyAlgorithm = SecKeyIsAlgorithmSupported(privateKey, .sign, .ecdsaSignatureMessageX962SHA256)
            ? .ecdsaSignatureMessageX962SHA256
            : .rsaSignatureMessagePKCS1v15SHA256

        var signError: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(privateKey, algorithm, challenge as CFData, &signError) as Data? else {
            throw IdentityStoreError.signingChallengeFailed
        }

        var verifyError: Unmanaged<CFError>?
        guard SecKeyVerifySignature(publicKey, algorithm, challenge as CFData, signature as CFData, &verifyError) else {
            throw IdentityStoreError.signingChallengeFailed
        }
    }

    /// Builds a strict local-only, non-syncable Keychain attribute dictionary.
    public func localOnlyStorageAttributes(account: String, data: Data) -> [String: Any] {
        var query = LocalKeychainBlobStore(service: service, accessGroup: accessGroup).baseQuery(account: account)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecValueData as String] = data
        return query
    }
}
