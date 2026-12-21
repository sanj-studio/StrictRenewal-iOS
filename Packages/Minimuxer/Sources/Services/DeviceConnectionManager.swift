//
//  DeviceConnectionManager.swift
//  Minimuxer
//
//  Created by Magesh K on 16/08/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
internal import MinimuxerCommon
internal import DeviceGatewayAPI

actor DeviceConnectionManager {
    let gateway: any DeviceGatewayAPI

    private var interfacesCache: Set<NetInfo> = []
    private var connectionConfigCache: ConnectionConfigBinding?
    private var lastConnectionMode: DeviceConnectionMode? = nil
    private var lastServicePort: UInt16? = nil
    private var lastPairingFileType: PairingProtocol? = nil
    
    // local vpn params
    var vpnIface: TunnelNetInfo?
    var reportedPeerIp: String?
    var derivedPeerIp: String?
    var derivedPeerSubnetMask: String?
    var isDerivedPeerIpReachable = false
    var overridePeerIp: String?
    var isOverridePeerIpReachable = false
    var lastProbeDiagnostic: LocalVPNProbeDiagnostic?

    // remote server params
    var remoteServerIp: String?
    var isRemoteServerIpReachable = false

    private let lock = NSLock()
    private nonisolated(unsafe) var cachedDeviceProbeTimeout: Int

    nonisolated var deviceProbeTimeout: Int {
        get { lock.withLock { cachedDeviceProbeTimeout } }
        set { lock.withLock { cachedDeviceProbeTimeout = newValue } }
    }

    init(gateway: any DeviceGatewayAPI, deviceProbeTimeout: Int = MinimuxerConstants.defaultTCPProbeTimeoutMs) {
        self.gateway = gateway
        self.cachedDeviceProbeTimeout = deviceProbeTimeout
    }

    func bindConnectionConfig(_ binding: ConnectionConfigBinding) {
        connectionConfigCache = binding
        // ensure started if not started already
        let connectionMode = binding.getConnectionMode()
        verboseLog("""
        [minimuxer] [iface] preferred connection mode set in binding
          • mode: .\(connectionMode) 
          • overrideTunnelPeerIp: \(binding.getOverrideTunnelPeerIp()) 
          • remoteServerIp: \(binding.getRemoteServerIp()) 
        
        """)
    }
    
    func getPreferredConnectionMode() -> DeviceConnectionMode {
        connectionConfigCache?.getConnectionMode() ?? .notConfigured
    }

    nonisolated private func tcpProbeResult(_ ip: String?) -> TCPProbeResult? {
        guard let ip, !ip.isEmpty else {
            debugLog("[minimuxer] [iface] tcpProbe skipped — IP is nil or empty")
            return nil
        }
        let port = gateway.servicePort
        let outcome = NetworkUtils.probeTCP(ip: ip, port: port, timeoutMs: deviceProbeTimeout)
        debugLog("[minimuxer] [iface] tcpProbe \(outcome.compactDescription) (protocol: .\(gateway.pairingFileType))")
        return outcome
    }

    nonisolated private func tcpProbe(_ ip: String?) -> Bool {
        tcpProbeResult(ip)?.reachable ?? false
    }

    @discardableResult
    func refresh(quietScan: Bool = false) async -> Bool {
        let connectionMode = getPreferredConnectionMode()
        let currentServicePort = gateway.servicePort
        let currentPairingFileType = gateway.pairingFileType
        let isServiceEndpointUnchanged = lastServicePort == currentServicePort && lastPairingFileType == currentPairingFileType
        defer {
            lastConnectionMode = connectionMode
            lastServicePort = currentServicePort
            lastPairingFileType = currentPairingFileType
        }

        switch connectionMode {
            case .notConfigured:
                debugLog("[minimuxer] [iface] connection mode not configured. skipping refresh...")
                return false
            
            case .localVPN:
                // cache last state in locals
                let lastInterfacesCache = interfacesCache
                let lastVpnIface = vpnIface
                let lastReportedPeer = reportedPeerIp
                let lastDerivedPeer = derivedPeerIp
                let lastDerivedPeerMask = derivedPeerSubnetMask
                let lastOverrideIp = overridePeerIp
                let lastIsDerivedPeerIpReachable = isDerivedPeerIpReachable
                let lastIsOverridePeerIpReachable = isOverridePeerIpReachable
                // set new states
                interfacesCache = NetworkIfaceScanner.scan(quiet: quietScan)
                
                let (resolvedTunnel, candidatePeer, isDerivedReachable) = await resolveLocalVPNTunnel(from: interfacesCache)
                vpnIface = resolvedTunnel
                reportedPeerIp = resolvedTunnel?.linkLayerDestinationIP?.v4?.host
                derivedPeerIp = candidatePeer?.ip
                derivedPeerSubnetMask = candidatePeer?.mask
                isDerivedPeerIpReachable = isDerivedReachable

                let rawOverrideIp = connectionConfigCache?.getOverrideTunnelPeerIp()
                overridePeerIp = (rawOverrideIp?.isEmpty ?? true) ? nil : rawOverrideIp
                isOverridePeerIpReachable = tcpProbe(overridePeerIp)
            
                let isOverrideIpUnchanged = lastOverrideIp == overridePeerIp
                let isDerivedIpUnchanged = lastDerivedPeer == derivedPeerIp && lastDerivedPeerMask == derivedPeerSubnetMask
                let isReportedIpUnchanged = lastReportedPeer == reportedPeerIp
                if lastConnectionMode == connectionMode &&
                    isServiceEndpointUnchanged &&
                    lastInterfacesCache == interfacesCache &&
                    isOverrideIpUnchanged && isDerivedIpUnchanged && isReportedIpUnchanged &&
                    lastIsDerivedPeerIpReachable == isDerivedPeerIpReachable &&
                    lastIsOverridePeerIpReachable == isOverridePeerIpReachable
                {
                    debugLog("[minimuxer] [iface] no interface state changes detected, skipping refresh")
                    return false
                }
                
                // continue updating
                debugLog("[minimuxer] [iface] using the first uTun vpn interface info")
                // set states for this mode
                // NOTE: we do not alter user configured remote override peer IP
                connectionConfigCache?.setTunnelIfaceIp(vpnIface?.interfaceAddresses.v4.first?.host)
                connectionConfigCache?.setTunnelIfaceSubnetMask(vpnIface?.interfaceAddresses.v4.first?.mask)
                connectionConfigCache?.setTunnelPeerIp(derivedPeerIp)
                connectionConfigCache?.setTunnelPeerSubnetMask(derivedPeerSubnetMask)
                connectionConfigCache?.setTunnelPeerReachable(isDerivedPeerIpReachable)
                connectionConfigCache?.setOverrideTunnelPeerReachable(isOverridePeerIpReachable)
                // clear auto discovered reachability state
                connectionConfigCache?.setRemoteReachable(false)
            
                debugLog("""
                [minimuxer] [iface] refresh - rescan routes
                  • mode: .\(connectionMode)
                  • local iface count: \(interfacesCache.count)
                  • probable-vpn host: \(vpnIface?.interfaceAddresses.v4.first?.host ?? "nil")
                  • probable-vpn mask: \(vpnIface?.interfaceAddresses.v4.first?.mask ?? "nil")
                  • probable-vpn destination gateway IP: \(reportedPeerIp ?? "nil")
                  • probable-vpn derived peer IP: \(derivedPeerIp ?? "nil")
                  • probable-vpn derived peer mask: \(derivedPeerSubnetMask ?? "nil")
                  • override peer IP: \(overridePeerIp ?? "nil")
                  • override peer reachable: \(isOverridePeerIpReachable)
                
                """)
                return true

            case .remoteServer:
                let rawServerIp = connectionConfigCache?.getRemoteServerIp()
                let serverIp = (rawServerIp?.isEmpty ?? true) ? nil : rawServerIp
                let reachable = tcpProbe(serverIp)
                if self.lastConnectionMode == connectionMode &&
                    isServiceEndpointUnchanged &&
                    serverIp == remoteServerIp &&
                    reachable == isRemoteServerIpReachable {
                    debugLog("[minimuxer] [iface] no remote server state changes detected, skipping refresh")
                    return false
                }
                remoteServerIp = serverIp
                isRemoteServerIpReachable = reachable
                // set states for this mode
                // NOTE: we do not alter user configured remote server IP
                connectionConfigCache?.setRemoteReachable(reachable)
                // clear auto discovered states but not explicit override!
                connectionConfigCache?.setTunnelIfaceIp(nil)
                connectionConfigCache?.setTunnelIfaceSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerIp(nil)
                connectionConfigCache?.setTunnelPeerSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerReachable(false)
                connectionConfigCache?.setOverrideTunnelPeerReachable(false)
                reportedPeerIp = nil
            
                debugLog("""
                [minimuxer] [iface] refresh
                  • mode: .\(connectionMode)
                  • remote server IP: \(remoteServerIp ?? "nil")
                  • remote server reachable: \(isRemoteServerIpReachable)
                
                """)
                return true
        }
    }

    private struct CandidatePeer: Equatable, Sendable {
        let tunnel: TunnelNetInfo
        let ip: String
        let mask: String?
    }

    private func resolveLocalVPNTunnel(from interfaces: Set<NetInfo>) async -> (tunnel: TunnelNetInfo?, candidatePeer: CandidatePeer?, isReachable: Bool) {
        let port = gateway.servicePort
        let timeoutMs = deviceProbeTimeout
        let allUTuns = interfaces
            .compactMap { $0 as? TunnelNetInfo }
            .filter { $0.tunnelType == .utun }
            .sorted { $0.name < $1.name }

        let utunSummaries = allUTuns.map { tunnel -> String in
            let v4 = tunnel.interfaceAddresses.v4.isEmpty
                ? "none"
                : tunnel.interfaceAddresses.v4.map(\.host).joined(separator: "|")
            return "\(tunnel.name)(v4=\(v4),v6=\(tunnel.interfaceAddresses.v6.count))"
        }

        let descriptors = allUTuns.map { tunnel in
            LocalVPNTunnelPolicy.TunnelDescriptor(
                name: tunnel.name,
                ipv4Addresses: tunnel.interfaceAddresses.v4.map(\.host),
                ipv6Count: tunnel.interfaceAddresses.v6.count,
                routes: tunnel.destinationRoutes.map {
                    LocalVPNTunnelPolicy.RouteCandidate(
                        gatewayIPv4: $0.gatewayIPv4,
                        destinationIPv4: $0.destinationIPv4,
                        destinationIPv4Mask: $0.destinationIPv4Mask
                    )
                },
                linkLayerDestinationIPv4: tunnel.linkLayerDestinationIP?.v4?.host
            )
        }

        let hasIPv4UTun = LocalVPNTunnelPolicy.hasEligibleIPv4UTun(in: descriptors)
        let tunnelByName = Dictionary(uniqueKeysWithValues: allUTuns.map { ($0.name, $0) })
        let policyCandidates = LocalVPNTunnelPolicy.resolveCandidatePeers(
            from: descriptors,
            fallbackPeerIP: MinimuxerConstants.defaultLoopbackPeerIp
        )
        let candidates: [CandidatePeer] = policyCandidates.compactMap { item in
            guard let tunnel = tunnelByName[item.tunnelName] else { return nil }
            return CandidatePeer(tunnel: tunnel, ip: item.ip, mask: item.mask)
        }

        guard !candidates.isEmpty else {
            lastProbeDiagnostic = LocalVPNProbeDiagnostic(
                pathStatus: "unknown",
                hasIPv4UTun: hasIPv4UTun,
                servicePort: port,
                timeoutMs: timeoutMs,
                utunInterfaces: utunSummaries,
                candidatePeers: [],
                probeResults: [],
                probeErrnoCodes: [],
                selectedPeerIp: nil
            )
            return (nil, nil, false)
        }

        // Parallelized TCP service port probing across all deduplicated candidates (including fallback 10.7.0.1).
        let (resolved, probeOutcomes) = await withTaskGroup(
            of: (Int, CandidatePeer, TCPProbeResult).self,
            returning: (CandidatePeer?, [(Int, TCPProbeResult)]).self
        ) { group in
            for (index, candidate) in candidates.enumerated() {
                group.addTask {
                    let result = NetworkUtils.probeTCP(ip: candidate.ip, port: port, timeoutMs: timeoutMs)
                    return (index, candidate, result)
                }
            }
            var outcomes: [(Int, TCPProbeResult)] = []
            for await (index, candidate, result) in group {
                outcomes.append((index, result))
                if result.reachable {
                    group.cancelAll()
                    return (candidate, outcomes)
                }
            }
            return (nil, outcomes)
        }

        let sortedOutcomes = probeOutcomes
            .sorted { $0.0 < $1.0 }
            .map(\.1)
        let formattedProbes = sortedOutcomes.map(\.compactDescription)
        let probeErrnoCodes = sortedOutcomes.compactMap(\.errnoCode)

        lastProbeDiagnostic = LocalVPNProbeDiagnostic(
            pathStatus: "unknown",
            hasIPv4UTun: hasIPv4UTun,
            servicePort: port,
            timeoutMs: timeoutMs,
            utunInterfaces: utunSummaries,
            candidatePeers: candidates.map(\.ip),
            probeResults: formattedProbes,
            probeErrnoCodes: probeErrnoCodes,
            selectedPeerIp: resolved?.ip
        )

        if let resolved {
            return (resolved.tunnel, resolved, true)
        }

        return (nil, nil, false)
    }
}
