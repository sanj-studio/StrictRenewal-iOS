import Foundation

public struct ManagedExtensionTarget: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { bundleID }
    public let bundleID: String
    public let displayName: String
    public let profileExpiration: Date?
    public let entitlementsDigest: String?

    public init(
        bundleID: String,
        displayName: String,
        profileExpiration: Date? = nil,
        entitlementsDigest: String? = nil
    ) {
        self.bundleID = bundleID
        self.displayName = displayName
        self.profileExpiration = profileExpiration
        self.entitlementsDigest = entitlementsDigest
    }
}

public struct ManagedAppTarget: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { bundleID }
    public let bundleID: String
    public let teamID: String
    public let displayName: String
    public let version: String
    public let buildNumber: String
    public let profileExpiration: Date?
    public let entitlementsDigest: String?
    public let extensions: [ManagedExtensionTarget]
    public let isSelfApp: Bool

    public init(
        bundleID: String,
        teamID: String,
        displayName: String,
        version: String,
        buildNumber: String,
        profileExpiration: Date? = nil,
        entitlementsDigest: String? = nil,
        extensions: [ManagedExtensionTarget] = [],
        isSelfApp: Bool = false
    ) {
        self.bundleID = bundleID
        self.teamID = teamID
        self.displayName = displayName
        self.version = version
        self.buildNumber = buildNumber
        self.profileExpiration = profileExpiration
        self.entitlementsDigest = entitlementsDigest
        self.extensions = extensions
        self.isSelfApp = isSelfApp
    }
}

public struct TeamAccountQuota: Codable, Equatable, Sendable {
    public let teamID: String
    public let teamName: String
    public let isPersonalTeam: Bool
    public let registeredAppIDs: [String]
    public let maxAppIDLimit: Int?

    public var remainingAppIDSlots: Int? {
        guard let maxAppIDLimit else { return nil }
        return max(0, maxAppIDLimit - registeredAppIDs.count)
    }

    public init(
        teamID: String,
        teamName: String,
        isPersonalTeam: Bool,
        registeredAppIDs: [String],
        maxAppIDLimit: Int? = nil
    ) {
        self.teamID = teamID
        self.teamName = teamName
        self.isPersonalTeam = isPersonalTeam
        self.registeredAppIDs = registeredAppIDs
        self.maxAppIDLimit = maxAppIDLimit
    }
}

public struct RenewalComponentOutcome: Codable, Equatable, Sendable {
    public let bundleID: String
    public let succeeded: Bool
    public let newExpiration: Date?
    public let errorMessage: String?

    public init(bundleID: String, succeeded: Bool, newExpiration: Date? = nil, errorMessage: String? = nil) {
        self.bundleID = bundleID
        self.succeeded = succeeded
        self.newExpiration = newExpiration
        self.errorMessage = errorMessage
    }
}


/// Only the current network/scan generation can authorize renewal.
public struct InventoryVerification: Sendable {
    public private(set) var generation = 0
    public private(set) var isVerified = false

    public init() {}

    public mutating func invalidate() {
        generation += 1
        isVerified = false
    }

    @discardableResult public mutating func confirm(generation: Int) -> Bool {
        guard self.generation == generation else { return false }
        isVerified = true
        return true
    }
}
