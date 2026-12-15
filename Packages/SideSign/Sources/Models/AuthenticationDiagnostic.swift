import Foundation

public struct AuthenticationDiagnostic: Sendable, CustomStringConvertible {
    public enum Phase: String, Sendable {
        case srpInit = "srp-init"
        case srpComplete = "srp-complete"
        case trustedDeviceCodeRequest = "trusted-device-code-request"
        case trustedDeviceCodeVerification = "trusted-device-code-verification"
        case smsCodeRequest = "sms-code-request"
        case smsCodeVerification = "sms-code-verification"
        case voiceCodeRequest = "voice-code-request"
        case voiceCodeVerification = "voice-code-verification"
        case tokenExchange = "token-exchange"
        case developerAccountLookup = "developer-account-lookup"
        case teamLookup = "team-lookup"
        case sessionSave = "session-save"
    }

    public let phase: Phase
    public let httpStatus: Int?
    public let appleErrorCode: Int?
    public let appleStatusCode: Int?
    public let transportCode: Int?

    public init(
        phase: Phase,
        httpStatus: Int? = nil,
        appleErrorCode: Int? = nil,
        appleStatusCode: Int? = nil,
        transportCode: Int? = nil
    ) {
        self.phase = phase
        self.httpStatus = httpStatus
        self.appleErrorCode = appleErrorCode
        self.appleStatusCode = appleStatusCode
        self.transportCode = transportCode
    }

    public var description: String {
        var fields = ["AUTH_DIAGNOSTIC", "phase=\(phase.rawValue)"]
        if let httpStatus { fields.append("http=\(httpStatus)") }
        if let appleErrorCode { fields.append("apple=\(appleErrorCode)") }
        if let appleStatusCode { fields.append("apple-status=\(appleStatusCode)") }
        if let transportCode { fields.append("transport=\(transportCode)") }
        return fields.joined(separator: " ")
    }

    static func response(phase: Phase, httpStatus: Int?, body: Data) -> Self {
        let root = (try? PropertyListSerialization.propertyList(from: body, format: nil)) as? [String: Any]
            ?? (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        let response = (root?["Response"] as? [String: Any]) ?? root
        let status = response?["Status"] as? [String: Any]
        return Self(
            phase: phase,
            httpStatus: httpStatus,
            appleErrorCode: nonzeroCode(status?["ec"]) ?? nonzeroCode(response?["ec"]),
            appleStatusCode: nonzeroCode(status?["hsc"]) ?? nonzeroCode(response?["hsc"])
        )
    }

    private static func nonzeroCode(_ value: Any?) -> Int? {
        let parsed = (value as? Int) ?? (value as? String).flatMap(Int.init)
        guard let parsed, parsed != 0 else { return nil }
        return parsed
    }
}
