import dnssd
import Foundation
import Network

public enum RemotePairingPortMode: String, CaseIterable, Codable, Identifiable, Sendable {
    case automatic
    case defaultPort
    case manualOverride

    public var id: String { rawValue }
}

public struct RemotePairingPortConfiguration: Equatable, Sendable {
    public let mode: RemotePairingPortMode
    public let manualOverridePort: UInt16?

    public init(mode: RemotePairingPortMode = .automatic, manualOverridePort: UInt16? = nil) {
        self.mode = mode
        if let port = manualOverridePort, port > 0 {
            self.manualOverridePort = port
        } else {
            self.manualOverridePort = nil
        }
    }
}

public struct RemotePairingPortResolution: Equatable, Sendable {
    public let mode: RemotePairingPortMode
    public let candidates: [UInt16]
    public let manualOverridePort: UInt16?
    public let bonjourPort: UInt16?
    public let cachedPort: UInt16?

    public init(
        mode: RemotePairingPortMode,
        candidates: [UInt16],
        manualOverridePort: UInt16?,
        bonjourPort: UInt16?,
        cachedPort: UInt16?
    ) {
        self.mode = mode
        self.candidates = candidates
        self.manualOverridePort = manualOverridePort
        self.bonjourPort = bonjourPort
        self.cachedPort = cachedPort
    }

    public var primaryPort: UInt16 {
        candidates.first ?? RemotePairingPortDiscovery.defaultPort
    }
}

/// Discovers the active `_remotepairing._tcp.` port via `NWBrowser` + DNS-SD SRV resolution,
/// persists `lastDiscoveredPort`, and builds deterministic 3-tier fallback candidates:
/// `[manual override] -> [live Bonjour discovery] -> [last cached port, 49152]`.
public final class RemotePairingPortDiscovery: @unchecked Sendable {
    public typealias BonjourProbe = @Sendable (_ preferredIdentifier: String?, _ timeoutSeconds: TimeInterval) async -> UInt16?

    public static let serviceType = "_remotepairing._tcp."
    public static let nwBrowserServiceType = "_remotepairing._tcp"
    public static let defaultPort: UInt16 = 49152
    public static let defaultTimeoutSeconds: TimeInterval = 1.5

    public static let lastDiscoveredPortKey = "strictRenewal.remotePairing.lastDiscoveredPort"
    public static let portModeKey = "strictRenewal.remotePairing.portMode"
    public static let manualOverridePortKey = "strictRenewal.remotePairing.manualOverridePort"

    private let userDefaults: UserDefaults
    private let timeoutSeconds: TimeInterval
    private let bonjourProbe: BonjourProbe
    private let lock = NSLock()

    public init(
        userDefaults: UserDefaults = .standard,
        timeoutSeconds: TimeInterval = RemotePairingPortDiscovery.defaultTimeoutSeconds,
        bonjourProbe: BonjourProbe? = nil
    ) {
        self.userDefaults = userDefaults
        self.timeoutSeconds = max(0.2, timeoutSeconds)
        self.bonjourProbe = bonjourProbe ?? { preferredIdentifier, timeout in
            await RemotePairingPortDiscovery.browseBonjourPort(
                preferredIdentifier: preferredIdentifier,
                timeoutSeconds: timeout
            )
        }
    }

    public var lastDiscoveredPort: UInt16? {
        get {
            lock.withLock {
                let raw = userDefaults.integer(forKey: Self.lastDiscoveredPortKey)
                guard raw > 0, raw <= Int(UInt16.max) else { return nil }
                return UInt16(raw)
            }
        }
        set {
            lock.withLock {
                if let port = newValue, port > 0 {
                    userDefaults.set(Int(port), forKey: Self.lastDiscoveredPortKey)
                } else {
                    userDefaults.removeObject(forKey: Self.lastDiscoveredPortKey)
                }
            }
        }
    }

    public var portMode: RemotePairingPortMode {
        get {
            lock.withLock {
                guard let raw = userDefaults.string(forKey: Self.portModeKey),
                      let mode = RemotePairingPortMode(rawValue: raw) else {
                    return .automatic
                }
                return mode
            }
        }
        set {
            lock.withLock {
                userDefaults.set(newValue.rawValue, forKey: Self.portModeKey)
            }
        }
    }

    public var manualOverridePort: UInt16? {
        get {
            lock.withLock {
                let raw = userDefaults.integer(forKey: Self.manualOverridePortKey)
                guard raw > 0, raw <= Int(UInt16.max) else { return nil }
                return UInt16(raw)
            }
        }
        set {
            lock.withLock {
                if let port = newValue, port > 0 {
                    userDefaults.set(Int(port), forKey: Self.manualOverridePortKey)
                } else {
                    userDefaults.removeObject(forKey: Self.manualOverridePortKey)
                }
            }
        }
    }

    public var currentConfiguration: RemotePairingPortConfiguration {
        lock.withLock {
            let mode: RemotePairingPortMode
            if let raw = userDefaults.string(forKey: Self.portModeKey),
               let parsed = RemotePairingPortMode(rawValue: raw) {
                mode = parsed
            } else {
                mode = .automatic
            }
            let rawManual = userDefaults.integer(forKey: Self.manualOverridePortKey)
            let manual = (rawManual > 0 && rawManual <= Int(UInt16.max)) ? UInt16(rawManual) : nil
            return RemotePairingPortConfiguration(mode: mode, manualOverridePort: manual)
        }
    }

    /// Builds deduplicated 3-tier port candidates:
    /// `[manualOverride] -> [bonjourDiscovered] -> [lastDiscovered, defaultPort]`.
    public static func buildCandidatePorts(
        manualOverridePort: UInt16?,
        bonjourDiscoveredPort: UInt16?,
        lastDiscoveredPort: UInt16?,
        defaultPort: UInt16 = RemotePairingPortDiscovery.defaultPort
    ) -> [UInt16] {
        var result: [UInt16] = []
        var seen = Set<UInt16>()

        func appendIfValid(_ port: UInt16?) {
            guard let port, port > 0, !seen.contains(port) else { return }
            seen.insert(port)
            result.append(port)
        }

        // Tier 1: Manual override
        appendIfValid(manualOverridePort)
        // Tier 2: Live Bonjour discovery
        appendIfValid(bonjourDiscoveredPort)
        // Tier 3: Persisted last discovered port, then default 49152
        appendIfValid(lastDiscoveredPort)
        appendIfValid(defaultPort)

        if result.isEmpty {
            result.append(RemotePairingPortDiscovery.defaultPort)
        }
        return result
    }

    /// Mode-aware candidate builder for UI settings (`automatic`, `defaultPort`, `manualOverride`).
    public static func buildCandidatePorts(
        mode: RemotePairingPortMode,
        manualOverridePort: UInt16?,
        bonjourDiscoveredPort: UInt16?,
        lastDiscoveredPort: UInt16?,
        defaultPort: UInt16 = RemotePairingPortDiscovery.defaultPort
    ) -> [UInt16] {
        switch mode {
        case .defaultPort:
            return [defaultPort > 0 ? defaultPort : RemotePairingPortDiscovery.defaultPort]
        case .automatic:
            return buildCandidatePorts(
                manualOverridePort: nil,
                bonjourDiscoveredPort: bonjourDiscoveredPort,
                lastDiscoveredPort: lastDiscoveredPort,
                defaultPort: defaultPort
            )
        case .manualOverride:
            return buildCandidatePorts(
                manualOverridePort: manualOverridePort,
                bonjourDiscoveredPort: bonjourDiscoveredPort,
                lastDiscoveredPort: lastDiscoveredPort,
                defaultPort: defaultPort
            )
        }
    }

    /// Parses a user-entered port string (accepting `1...65535`).
    public static func parsePort(_ raw: String) -> UInt16? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let value = UInt16(trimmed), value > 0 else {
            return nil
        }
        return value
    }

    /// Performs a short-timeout Bonjour discovery and persists `lastDiscoveredPort` on success.
    public func discoverBonjourPort(
        preferredIdentifier: String? = nil,
        timeoutSeconds: TimeInterval? = nil
    ) async -> UInt16? {
        let timeout = max(0.2, timeoutSeconds ?? self.timeoutSeconds)
        let discovered = await bonjourProbe(preferredIdentifier, timeout)
        if let port = discovered, port > 0 {
            lastDiscoveredPort = port
            return port
        }
        return nil
    }

    /// Resolves port candidates according to the persisted configuration.
    public func resolveCandidates(
        preferredIdentifier: String? = nil,
        timeoutSeconds: TimeInterval? = nil
    ) async -> RemotePairingPortResolution {
        let config = currentConfiguration
        let priorCached = lastDiscoveredPort

        switch config.mode {
        case .defaultPort:
            return RemotePairingPortResolution(
                mode: .defaultPort,
                candidates: Self.buildCandidatePorts(
                    mode: .defaultPort,
                    manualOverridePort: nil,
                    bonjourDiscoveredPort: nil,
                    lastDiscoveredPort: priorCached
                ),
                manualOverridePort: nil,
                bonjourPort: nil,
                cachedPort: priorCached
            )

        case .automatic:
            let bonjour = await discoverBonjourPort(
                preferredIdentifier: preferredIdentifier,
                timeoutSeconds: timeoutSeconds
            )
            let candidates = Self.buildCandidatePorts(
                mode: .automatic,
                manualOverridePort: nil,
                bonjourDiscoveredPort: bonjour,
                lastDiscoveredPort: priorCached
            )
            return RemotePairingPortResolution(
                mode: .automatic,
                candidates: candidates,
                manualOverridePort: nil,
                bonjourPort: bonjour,
                cachedPort: priorCached
            )

        case .manualOverride:
            let bonjour = await discoverBonjourPort(
                preferredIdentifier: preferredIdentifier,
                timeoutSeconds: timeoutSeconds
            )
            let candidates = Self.buildCandidatePorts(
                mode: .manualOverride,
                manualOverridePort: config.manualOverridePort,
                bonjourDiscoveredPort: bonjour,
                lastDiscoveredPort: priorCached
            )
            return RemotePairingPortResolution(
                mode: .manualOverride,
                candidates: candidates,
                manualOverridePort: config.manualOverridePort,
                bonjourPort: bonjour,
                cachedPort: priorCached
            )
        }
    }

    // MARK: - Live NWBrowser + DNS-SD SRV Resolution

    private final class DiscoverySession: @unchecked Sendable {
        let queue = DispatchQueue(label: "strictRenewal.remotePairingPortDiscovery")
        let preferredIdentifier: String?
        let continuation: CheckedContinuation<UInt16?, Never>
        var browser: NWBrowser?
        var timeoutItem: DispatchWorkItem?
        var activeResolves: [(ref: DNSServiceRef, context: UnsafeMutableRawPointer)] = []
        var startedServiceKeys = Set<String>()
        var fallbackPort: UInt16?
        var finished = false

        init(preferredIdentifier: String?, continuation: CheckedContinuation<UInt16?, Never>) {
            let trimmed = preferredIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines)
            self.preferredIdentifier = (trimmed?.isEmpty == false) ? trimmed?.lowercased() : nil
            self.continuation = continuation
        }

        func finish(with port: UInt16?) {
            guard !finished else { return }
            finished = true
            timeoutItem?.cancel()
            timeoutItem = nil
            browser?.stateUpdateHandler = nil
            browser?.browseResultsChangedHandler = nil
            browser?.cancel()
            browser = nil
            for entry in activeResolves {
                DNSServiceRefDeallocate(entry.ref)
                Unmanaged<ResolveCallbackBox>.fromOpaque(entry.context).release()
            }
            activeResolves.removeAll()
            continuation.resume(returning: port ?? fallbackPort)
        }

        func handleResolved(port: UInt16, serviceName: String, txtSummary: String) {
            guard !finished, port > 0 else { return }
            if fallbackPort == nil {
                fallbackPort = port
            }
            guard let preferred = preferredIdentifier else {
                finish(with: port)
                return
            }
            let lowerName = serviceName.lowercased()
            let lowerTXT = txtSummary.lowercased()
            if lowerName.contains(preferred) || lowerTXT.contains(preferred) {
                finish(with: port)
            }
        }
    }

    private final class ResolveCallbackBox: @unchecked Sendable {
        unowned let session: DiscoverySession
        let serviceName: String

        init(session: DiscoverySession, serviceName: String) {
            self.session = session
            self.serviceName = serviceName
        }
    }

    public static func browseBonjourPort(
        preferredIdentifier: String? = nil,
        timeoutSeconds: TimeInterval = RemotePairingPortDiscovery.defaultTimeoutSeconds
    ) async -> UInt16? {
        await withCheckedContinuation { continuation in
            let session = DiscoverySession(
                preferredIdentifier: preferredIdentifier,
                continuation: continuation
            )
            let params = NWParameters.tcp
            params.includePeerToPeer = true
            let browser = NWBrowser(
                for: .bonjour(type: nwBrowserServiceType, domain: nil),
                using: params
            )
            session.browser = browser

            let timeoutItem = DispatchWorkItem {
                session.finish(with: nil)
            }
            session.timeoutItem = timeoutItem
            session.queue.asyncAfter(deadline: .now() + max(0.2, timeoutSeconds), execute: timeoutItem)

            browser.stateUpdateHandler = { state in
                switch state {
                case .failed, .cancelled:
                    session.finish(with: nil)
                default:
                    break
                }
            }

            browser.browseResultsChangedHandler = { results, _ in
                guard !session.finished else { return }
                for result in results {
                    guard case .service(let name, let type, let domain, let interface) = result.endpoint else {
                        continue
                    }
                    let key = "\(name)|\(type)|\(domain)|\(interface?.index ?? 0)"
                    guard session.startedServiceKeys.insert(key).inserted else { continue }

                    var serviceRef: DNSServiceRef?
                    let box = ResolveCallbackBox(session: session, serviceName: name)
                    let contextPtr = Unmanaged.passRetained(box).toOpaque()
                    let interfaceIndex = UInt32(interface?.index ?? 0)

                    let callback: DNSServiceResolveReply = { _, _, _, errorCode, _, _, port, txtLen, txtRecord, context in
                        guard errorCode == kDNSServiceErr_NoError,
                              let context else { return }
                        let resolvedPort = UInt16(bigEndian: port)
                        guard resolvedPort > 0 else { return }
                        let callbackBox = Unmanaged<ResolveCallbackBox>.fromOpaque(context).takeUnretainedValue()
                        var txtSummary = ""
                        if let txtRecord, txtLen > 0 {
                            let txtData = Data(bytes: txtRecord, count: Int(txtLen))
                            txtSummary = String(decoding: txtData, as: UTF8.self)
                        }
                        callbackBox.session.handleResolved(
                            port: resolvedPort,
                            serviceName: callbackBox.serviceName,
                            txtSummary: txtSummary
                        )
                    }

                    let status = DNSServiceResolve(
                        &serviceRef,
                        0,
                        interfaceIndex,
                        name,
                        type,
                        domain,
                        callback,
                        contextPtr
                    )

                    if status == kDNSServiceErr_NoError, let ref = serviceRef {
                        let queueStatus = DNSServiceSetDispatchQueue(ref, session.queue)
                        if queueStatus == kDNSServiceErr_NoError {
                            session.activeResolves.append((ref: ref, context: contextPtr))
                        } else {
                            DNSServiceRefDeallocate(ref)
                            Unmanaged<ResolveCallbackBox>.fromOpaque(contextPtr).release()
                        }
                    } else {
                        Unmanaged<ResolveCallbackBox>.fromOpaque(contextPtr).release()
                    }
                }
            }

            browser.start(queue: session.queue)
        }
    }
}
