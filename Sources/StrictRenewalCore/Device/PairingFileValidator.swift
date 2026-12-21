import Crypto
import Foundation

public enum PairingProtocolKind: String, Codable, Equatable, Sendable {
    case rppairing
    case lockdown

    public var displayName: String {
        switch self {
        case .rppairing:
            return "RemotePairing (iOS 17+)"
        case .lockdown:
            return "Lockdown (Legacy)"
        }
    }

    public var shortBadge: String {
        switch self {
        case .rppairing:
            return "RemotePairing"
        case .lockdown:
            return "Lockdown"
        }
    }
}

public struct ValidatedPairingFile: Equatable, Sendable {
    public let protocolKind: PairingProtocolKind
    public let canonicalXMLContent: String
    public let contentSHA256: String
    public let identifier: String
    public let convertedFromJSON: Bool

    public init(
        protocolKind: PairingProtocolKind,
        canonicalXMLContent: String,
        contentSHA256: String,
        identifier: String,
        convertedFromJSON: Bool
    ) {
        self.protocolKind = protocolKind
        self.canonicalXMLContent = canonicalXMLContent
        self.contentSHA256 = contentSHA256
        self.identifier = identifier
        self.convertedFromJSON = convertedFromJSON
    }

    public var identifierPrefix: String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count > 8 else { return trimmed }
        return "\(trimmed.prefix(8))…"
    }
}

public enum PairingFileValidationError: Error, LocalizedError, Equatable, Sendable {
    case fileNotFound
    case unreadableData
    case invalidFormat(String)
    case incompletePairingFile(protocolKind: PairingProtocolKind, missingKeys: [String])
    case invalidFieldValue(key: String, detail: String)
    case serializationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .fileNotFound:
            return CoreL10n.tr(
                "未找到设备配对文件。",
                "Device pairing file not found."
            )
        case .unreadableData:
            return CoreL10n.tr(
                "配对文件为空或无法读取。",
                "Pairing file is empty or unreadable."
            )
        case .invalidFormat(let detail):
            return CoreL10n.tr(
                "配对文件格式无效（需为 XML/Binary Plist 或 JSON 格式的 .rppairing）：\(detail)",
                "Invalid pairing file format (expected XML/Binary Plist or JSON .rppairing): \(detail)"
            )
        case .incompletePairingFile(let kind, let missingKeys):
            let keysText = missingKeys.joined(separator: ", ")
            return CoreL10n.tr(
                "配对文件（\(kind.shortBadge)）缺少必填字段：\(keysText)",
                "Incomplete \(kind.shortBadge) pairing file; missing required keys: \(keysText)"
            )
        case .invalidFieldValue(let key, let detail):
            return CoreL10n.tr(
                "配对文件字段 \(key) 无效：\(detail)",
                "Invalid pairing file field '\(key)': \(detail)"
            )
        case .serializationFailed(let detail):
            return CoreL10n.tr(
                "规范化配对文件为 XML Plist 失败：\(detail)",
                "Failed to serialize pairing file to canonical XML Plist: \(detail)"
            )
        }
    }
}

/// Validates `.rppairing` (XML/Binary Plist and JSON) and legacy `.lockdown` (`.mobiledevicepairing`)
/// files, normalizing them to canonical XML Plist strings ready for Minimuxer/idevice.
public enum PairingFileValidator {
    public static let remotePairingRequiredKeys: [String] = [
        "private_key",
        "public_key",
        "identifier"
    ]

    public static let lockdownRequiredKeys: [String] = [
        "WiFiMACAddress",
        "SystemBUID",
        "RootPrivateKey",
        "HostPrivateKey",
        "HostID",
        "RootCertificate",
        "UDID",
        "EscrowBag",
        "HostCertificate",
        "DeviceCertificate"
    ]

    private static let remotePairingBinaryKeys: Set<String> = [
        "private_key",
        "public_key",
        "alt_irk",
        "remote_unlock_host_key",
        "client_certificate",
        "server_certificate"
    ]

    private static let lockdownBinaryKeys: Set<String> = [
        "RootPrivateKey",
        "HostPrivateKey",
        "RootCertificate",
        "HostCertificate",
        "DeviceCertificate",
        "EscrowBag"
    ]

    private static let lockdownStringKeys: Set<String> = [
        "WiFiMACAddress",
        "SystemBUID",
        "HostID",
        "UDID"
    ]

    public static func validate(fileURL: URL) throws -> ValidatedPairingFile {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            throw PairingFileValidationError.fileNotFound
        }
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            throw PairingFileValidationError.unreadableData
        }
        return try validate(data: data)
    }

    public static func validate(content: String) throws -> ValidatedPairingFile {
        guard let data = content.data(using: .utf8), !data.isEmpty else {
            throw PairingFileValidationError.unreadableData
        }
        return try validate(data: data)
    }

    public static func validate(data: Data) throws -> ValidatedPairingFile {
        guard !data.isEmpty else {
            throw PairingFileValidationError.unreadableData
        }

        let cleanData = stripUTF8BOM(from: data)
        let (dictionary, convertedFromJSON) = try parseRawDictionary(from: cleanData)

        let missingRP = remotePairingRequiredKeys.filter { dictionary[$0] == nil }
        if missingRP.isEmpty {
            return try buildRemotePairingResult(from: dictionary, convertedFromJSON: convertedFromJSON)
        }

        let missingLockdown = lockdownRequiredKeys.filter { dictionary[$0] == nil }
        if missingLockdown.isEmpty && !convertedFromJSON {
            return try buildLockdownResult(from: dictionary)
        }

        if convertedFromJSON || missingRP.count < remotePairingRequiredKeys.count {
            throw PairingFileValidationError.incompletePairingFile(
                protocolKind: .rppairing,
                missingKeys: missingRP
            )
        }

        if missingLockdown.count < lockdownRequiredKeys.count {
            throw PairingFileValidationError.incompletePairingFile(
                protocolKind: .lockdown,
                missingKeys: missingLockdown
            )
        }

        throw PairingFileValidationError.invalidFormat(
            "Unrecognized pairing dictionary (neither .rppairing nor .lockdown)"
        )
    }

    private static func stripUTF8BOM(from data: Data) -> Data {
        if data.count >= 3, data[0] == 0xEF, data[1] == 0xBB, data[2] == 0xBF {
            return data.subdata(in: 3..<data.count)
        }
        return data
    }

    private static func parseRawDictionary(from data: Data) throws -> ([String: Any], Bool) {
        if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
            return (plist, false)
        }

        if let jsonObj = try? JSONSerialization.jsonObject(with: data, options: []),
           let jsonDict = jsonObj as? [String: Any] {
            let normalized = try normalizeJSONDictionary(jsonDict)
            return (normalized, true)
        }

        throw PairingFileValidationError.invalidFormat("Could not parse as Plist or JSON object")
    }

    private static func normalizeJSONDictionary(_ json: [String: Any]) throws -> [String: Any] {
        var result: [String: Any] = [:]
        for (key, value) in json {
            if value is NSNull {
                continue
            }
            if remotePairingBinaryKeys.contains(key) {
                result[key] = try decodeJSONBinaryField(value, forKey: key)
            } else if let nested = value as? [String: Any] {
                result[key] = try normalizeJSONDictionary(nested)
            } else if let array = value as? [Any] {
                result[key] = try normalizeJSONArray(array)
            } else {
                result[key] = value
            }
        }
        return result
    }

    private static func normalizeJSONArray(_ array: [Any]) throws -> [Any] {
        var cleaned: [Any] = []
        cleaned.reserveCapacity(array.count)
        for item in array {
            if item is NSNull {
                continue
            }
            if let nestedDict = item as? [String: Any] {
                cleaned.append(try normalizeJSONDictionary(nestedDict))
            } else if let nestedArray = item as? [Any] {
                cleaned.append(try normalizeJSONArray(nestedArray))
            } else {
                cleaned.append(item)
            }
        }
        return cleaned
    }

    private static func decodeJSONBinaryField(_ value: Any, forKey key: String) throws -> Data {
        if let existingData = value as? Data {
            return existingData
        }
        if let base64String = value as? String {
            let stripped = base64String.components(separatedBy: .whitespacesAndNewlines).joined()
            guard !stripped.isEmpty, let decoded = Data(base64Encoded: stripped), !decoded.isEmpty else {
                throw PairingFileValidationError.invalidFieldValue(
                    key: key,
                    detail: "Expected non-empty Base64-encoded binary data"
                )
            }
            return decoded
        }
        if let numbers = value as? [NSNumber], !numbers.isEmpty {
            var bytes: [UInt8] = []
            bytes.reserveCapacity(numbers.count)
            for num in numbers {
                if CFGetTypeID(num) == CFBooleanGetTypeID() {
                    throw PairingFileValidationError.invalidFieldValue(
                        key: key,
                        detail: "Unexpected boolean in byte array"
                    )
                }
                let intVal = num.intValue
                guard intVal >= 0, intVal <= 255, Double(intVal) == num.doubleValue else {
                    throw PairingFileValidationError.invalidFieldValue(
                        key: key,
                        detail: "Byte array contains value outside 0...255"
                    )
                }
                bytes.append(UInt8(intVal))
            }
            return Data(bytes)
        }
        throw PairingFileValidationError.invalidFieldValue(
            key: key,
            detail: "Expected Base64 string or byte array"
        )
    }

    private static func buildRemotePairingResult(
        from dict: [String: Any],
        convertedFromJSON: Bool
    ) throws -> ValidatedPairingFile {
        guard let identifier = (dict["identifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !identifier.isEmpty else {
            throw PairingFileValidationError.invalidFieldValue(
                key: "identifier",
                detail: "Expected non-empty String"
            )
        }
        guard let privateKey = dict["private_key"] as? Data, !privateKey.isEmpty else {
            throw PairingFileValidationError.invalidFieldValue(
                key: "private_key",
                detail: "Expected non-empty Data"
            )
        }
        guard let publicKey = dict["public_key"] as? Data, !publicKey.isEmpty else {
            throw PairingFileValidationError.invalidFieldValue(
                key: "public_key",
                detail: "Expected non-empty Data"
            )
        }

        let (xmlString, sha256) = try serializeCanonicalXMLPlist(dict)
        return ValidatedPairingFile(
            protocolKind: .rppairing,
            canonicalXMLContent: xmlString,
            contentSHA256: sha256,
            identifier: identifier,
            convertedFromJSON: convertedFromJSON
        )
    }

    private static func buildLockdownResult(from dict: [String: Any]) throws -> ValidatedPairingFile {
        for key in lockdownStringKeys {
            guard let str = dict[key] as? String else {
                throw PairingFileValidationError.invalidFieldValue(key: key, detail: "Expected String")
            }
            if key == "UDID", str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw PairingFileValidationError.invalidFieldValue(key: key, detail: "Expected non-empty String")
            }
        }
        for key in lockdownBinaryKeys {
            guard let bin = dict[key] as? Data, !bin.isEmpty else {
                throw PairingFileValidationError.invalidFieldValue(key: key, detail: "Expected non-empty Data")
            }
        }
        let udid = (dict["UDID"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let (xmlString, sha256) = try serializeCanonicalXMLPlist(dict)
        return ValidatedPairingFile(
            protocolKind: .lockdown,
            canonicalXMLContent: xmlString,
            contentSHA256: sha256,
            identifier: udid,
            convertedFromJSON: false
        )
    }

    private static func serializeCanonicalXMLPlist(_ dict: [String: Any]) throws -> (xmlString: String, sha256: String) {
        let xmlData: Data
        do {
            xmlData = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        } catch {
            throw PairingFileValidationError.serializationFailed(error.localizedDescription)
        }
        guard let xmlString = String(data: xmlData, encoding: .utf8), !xmlString.isEmpty else {
            throw PairingFileValidationError.serializationFailed("UTF-8 encoding failed")
        }
        let sha256 = SHA256.hash(data: xmlData).map { String(format: "%02x", $0) }.joined()
        return (xmlString, sha256)
    }
}
