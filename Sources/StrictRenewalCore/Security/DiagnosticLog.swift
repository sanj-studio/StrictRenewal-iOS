import Foundation

public enum DiagnosticStage: String, Codable, Sendable {
    case clientInfoSync = "client_info_sync"
    case anisetteProvision = "anisette_provision"
    case anisetteHeaders = "anisette_headers"
    case appleAuthInit = "apple_auth_init"
    case apple2FA = "apple_2fa"
    case identityCheck = "identity_check"
    case profileCheck = "profile_check"
}

public struct RedactedDiagnosticEvent: Codable, Equatable, Sendable {
    public let timestamp: Date
    public let stage: DiagnosticStage
    public let succeeded: Bool
    public let httpStatus: Int?
    public let appleErrorCode: Int?
    public let summary: String

    public init(
        timestamp: Date = Date(),
        stage: DiagnosticStage,
        succeeded: Bool,
        httpStatus: Int? = nil,
        appleErrorCode: Int? = nil,
        summary: String
    ) {
        self.timestamp = timestamp
        self.stage = stage
        self.succeeded = succeeded
        self.httpStatus = httpStatus
        self.appleErrorCode = appleErrorCode
        self.summary = Self.redact(summary)
    }

    public static func redact(_ raw: String) -> String {
        var sanitized = raw
        let secretMarkers = [
            "password", "token", "adi_pb", "spim", "cpim", "ptm", "tk",
            "x-apple-i-md", "x-apple-i-md-m", "authorization", "cookie", "p12"
        ]
        for marker in secretMarkers {
            if sanitized.range(of: marker, options: .caseInsensitive) != nil {
                sanitized = sanitized.replacingOccurrences(
                    of: #"(?i)("# + NSRegularExpression.escapedPattern(for: marker) + #"\s*[:=]\s*)[^\s,;]+"#,
                    with: "$1[REDACTED]",
                    options: .regularExpression
                )
            }
        }
        return sanitized
    }
}

public actor DiagnosticLog {
    public static let defaultMaxEvents = 200
    public static let defaultMaxAgeSeconds: TimeInterval = 7 * 24 * 60 * 60

    private var events: [RedactedDiagnosticEvent] = []
    private let maxEvents: Int
    private let maxAgeSeconds: TimeInterval
    private let fileURL: URL?

    public init(
        maxEvents: Int = DiagnosticLog.defaultMaxEvents,
        maxAgeSeconds: TimeInterval = DiagnosticLog.defaultMaxAgeSeconds,
        fileURL: URL? = nil,
        now: Date = Date()
    ) {
        self.maxEvents = max(1, maxEvents)
        self.maxAgeSeconds = max(60, maxAgeSeconds)
        self.fileURL = fileURL
        if let fileURL,
           let data = try? Data(contentsOf: fileURL),
           let loaded = try? JSONDecoder().decode([RedactedDiagnosticEvent].self, from: data) {
            self.events = Self.pruned(loaded, maxEvents: self.maxEvents, maxAgeSeconds: self.maxAgeSeconds, now: now)
        }
    }

    public func record(_ event: RedactedDiagnosticEvent, now: Date = Date()) {
        events.append(event)
        events = Self.pruned(events, maxEvents: maxEvents, maxAgeSeconds: maxAgeSeconds, now: now)
        persist()
    }

    public func snapshot(now: Date = Date()) -> [RedactedDiagnosticEvent] {
        events = Self.pruned(events, maxEvents: maxEvents, maxAgeSeconds: maxAgeSeconds, now: now)
        return events
    }

    /// Clears only diagnostic log entries; never touches auth sessions, signing identities, or pairing files.
    public func clear() {
        events.removeAll()
        if let fileURL {
            try? FileManager.default.removeItem(at: fileURL)
        }
    }

    public func exportJSONText(now: Date = Date()) -> String {
        let current = snapshot(now: now)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(current),
              let text = String(data: data, encoding: .utf8) else {
            return "[]"
        }
        return text
    }

    private func persist() {
        guard let fileURL, let data = try? JSONEncoder().encode(events) else { return }
        try? data.write(to: fileURL, options: .atomic)
    }

    private static func pruned(
        _ input: [RedactedDiagnosticEvent],
        maxEvents: Int,
        maxAgeSeconds: TimeInterval,
        now: Date
    ) -> [RedactedDiagnosticEvent] {
        let cutoff = now.addingTimeInterval(-maxAgeSeconds)
        let recent = input.filter { $0.timestamp >= cutoff }
        if recent.count > maxEvents {
            return Array(recent.suffix(maxEvents))
        }
        return recent
    }
}
