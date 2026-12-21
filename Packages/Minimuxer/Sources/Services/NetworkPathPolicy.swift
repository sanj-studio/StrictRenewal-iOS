import Network

/// The local tunnel may remain usable even if the general Internet path is down.
enum NetworkPathPolicy {
    static func allowsDeviceProbe(status: NWPath.Status, localVPN: Bool, tunnelPresent: Bool) -> Bool {
        status == .satisfied || (localVPN && tunnelPresent)
    }
}

/// Pure, testable tunnel selection and candidate peer policy shared by
/// NetworkObserverService (`isUTunAvailable`) and DeviceConnectionManager.
enum LocalVPNTunnelPolicy {
    static let defaultFallbackPeerIP = "10.7.0.1"

    struct RouteCandidate: Equatable, Sendable {
        let gatewayIPv4: String?
        let destinationIPv4: String?
        let destinationIPv4Mask: String?
    }

    struct TunnelDescriptor: Equatable, Sendable {
        let name: String
        let ipv4Addresses: [String]
        let ipv6Count: Int
        let routes: [RouteCandidate]
        let linkLayerDestinationIPv4: String?
    }

    struct PeerCandidate: Equatable, Sendable {
        let tunnelName: String
        let ip: String
        let mask: String?
        let isFallback: Bool
    }

    /// Requires a `utun*` interface with at least one IPv4 address.
    /// Allows dual-stack (IPv4 + IPv6) tunnels and excludes IPv6-only system utun interfaces.
    static func isEligibleIPv4UTun(_ tunnel: TunnelDescriptor) -> Bool {
        tunnel.name.lowercased().hasPrefix("utun") && !tunnel.ipv4Addresses.isEmpty
    }

    static func eligibleIPv4UTuns(from tunnels: [TunnelDescriptor]) -> [TunnelDescriptor] {
        tunnels
            .filter(isEligibleIPv4UTun)
            .sorted { $0.name < $1.name }
    }

    static func hasEligibleIPv4UTun(in tunnels: [TunnelDescriptor]) -> Bool {
        tunnels.contains(where: isEligibleIPv4UTun)
    }

    static func isValidCandidatePeer(_ ip: String, selfIPv4Addresses: [String]) -> Bool {
        guard !ip.isEmpty,
              ip != "0.0.0.0",
              ip != "default",
              ip != "255.255.255.255",
              !ip.hasPrefix("127."),
              !ip.hasPrefix("224."),
              !ip.hasPrefix("239.") else {
            return false
        }
        return !selfIPv4Addresses.contains(ip)
    }

    /// Collects deduplicated candidate peer IPs across eligible IPv4 utun tunnels.
    /// When at least one IPv4 utun is present and the fallback peer IP (default `10.7.0.1`)
    /// is not already included from routes/link-layer destination, appends it as a fallback candidate.
    static func resolveCandidatePeers(
        from tunnels: [TunnelDescriptor],
        fallbackPeerIP: String = defaultFallbackPeerIP
    ) -> [PeerCandidate] {
        let eligible = eligibleIPv4UTuns(from: tunnels)
        guard !eligible.isEmpty else { return [] }

        var candidates: [PeerCandidate] = []
        var seen = Set<String>()

        func add(_ ip: String?, mask: String?, tunnel: TunnelDescriptor, isFallback: Bool = false) {
            guard let ip,
                  isValidCandidatePeer(ip, selfIPv4Addresses: tunnel.ipv4Addresses),
                  !seen.contains(ip) else {
                return
            }
            seen.insert(ip)
            candidates.append(PeerCandidate(tunnelName: tunnel.name, ip: ip, mask: mask, isFallback: isFallback))
        }

        for tunnel in eligible {
            // Priority 1: Destination Gateway from route table
            for route in tunnel.routes {
                add(route.gatewayIPv4, mask: "255.255.255.255", tunnel: tunnel)
            }
            // Priority 2: Target Destination IP from route table
            for route in tunnel.routes {
                add(route.destinationIPv4, mask: route.destinationIPv4Mask, tunnel: tunnel)
            }
            // Priority 3: Point-to-point link layer destination
            add(tunnel.linkLayerDestinationIPv4, mask: "255.255.255.255", tunnel: tunnel)
        }

        // Priority 4: Fallback loopback peer IP when IPv4 utun exists without surfacing the peer via routes.
        if !fallbackPeerIP.isEmpty, !seen.contains(fallbackPeerIP) {
            let preferredFallbackTunnel =
                eligible.first {
                    $0.ipv4Addresses.contains { $0.hasPrefix("10.7.") }
                        && isValidCandidatePeer(fallbackPeerIP, selfIPv4Addresses: $0.ipv4Addresses)
                }
                ?? eligible.first {
                    isValidCandidatePeer(fallbackPeerIP, selfIPv4Addresses: $0.ipv4Addresses)
                }
            if let fallbackTunnel = preferredFallbackTunnel {
                add(fallbackPeerIP, mask: "255.255.255.255", tunnel: fallbackTunnel, isFallback: true)
            }
        }

        return candidates
    }
}
