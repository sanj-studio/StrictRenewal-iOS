import Darwin
import Network
import XCTest
@testable import Minimuxer
import MinimuxerCommon

final class NetworkPathPolicyTests: XCTestCase {
    func testLocalTunnelRemainsEligibleAcrossNetworkTransitions() {
        // Wi-Fi and cellular are both satisfied paths. Neither is privileged.
        XCTAssertTrue(NetworkPathPolicy.allowsDeviceProbe(status: .satisfied, localVPN: true, tunnelPresent: true))
        XCTAssertTrue(NetworkPathPolicy.allowsDeviceProbe(status: .unsatisfied, localVPN: true, tunnelPresent: true))
        XCTAssertTrue(NetworkPathPolicy.allowsDeviceProbe(status: .requiresConnection, localVPN: true, tunnelPresent: true))
        XCTAssertFalse(NetworkPathPolicy.allowsDeviceProbe(status: .unsatisfied, localVPN: true, tunnelPresent: false))
        XCTAssertTrue(NetworkPathPolicy.allowsDeviceProbe(status: .satisfied, localVPN: true, tunnelPresent: false))
        XCTAssertFalse(NetworkPathPolicy.allowsDeviceProbe(status: .unsatisfied, localVPN: false, tunnelPresent: true))
    }

    func testIPv6OnlySystemUTunIsExcludedFromLocalVPNDetection() {
        let systemUTun = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun0",
            ipv4Addresses: [],
            ipv6Count: 1,
            routes: [],
            linkLayerDestinationIPv4: nil
        )
        XCTAssertFalse(LocalVPNTunnelPolicy.hasEligibleIPv4UTun(in: [systemUTun]))
        XCTAssertTrue(LocalVPNTunnelPolicy.resolveCandidatePeers(from: [systemUTun]).isEmpty)
    }

    func testDualStackIPv4AndIPv6UTunIsIncludedWithoutDuplicatingExplicitPeer() {
        let dualStack = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun4",
            ipv4Addresses: ["10.7.0.10"],
            ipv6Count: 1,
            routes: [
                .init(gatewayIPv4: nil, destinationIPv4: "10.7.0.1", destinationIPv4Mask: "255.255.255.255")
            ],
            linkLayerDestinationIPv4: nil
        )
        XCTAssertTrue(LocalVPNTunnelPolicy.hasEligibleIPv4UTun(in: [dualStack]))
        let peers = LocalVPNTunnelPolicy.resolveCandidatePeers(from: [dualStack])
        XCTAssertEqual(peers.map(\.ip), ["10.7.0.1"])
        XCTAssertEqual(peers.first?.isFallback, false)
    }

    func testFallbackLoopbackPeerAddedWhenRoutesOmitPeer() {
        let noRoutes = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun5",
            ipv4Addresses: ["10.7.0.2"],
            ipv6Count: 0,
            routes: [],
            linkLayerDestinationIPv4: nil
        )
        let peers = LocalVPNTunnelPolicy.resolveCandidatePeers(from: [noRoutes])
        XCTAssertEqual(peers.map(\.ip), ["10.7.0.1"])
        XCTAssertEqual(peers.first?.isFallback, true)
        XCTAssertEqual(peers.first?.tunnelName, "utun5")
    }

    func testFallbackLoopbackPeerPrefers107TunnelAndRejectsSelfAddress() {
        let proxyUTun = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun3",
            ipv4Addresses: ["198.18.0.1"],
            ipv6Count: 1,
            routes: [.init(gatewayIPv4: nil, destinationIPv4: "198.18.0.2", destinationIPv4Mask: "255.255.255.255")],
            linkLayerDestinationIPv4: nil
        )
        let loopbackUTun = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun4",
            ipv4Addresses: ["10.7.0.10"],
            ipv6Count: 1,
            routes: [],
            linkLayerDestinationIPv4: nil
        )
        let peers = LocalVPNTunnelPolicy.resolveCandidatePeers(from: [proxyUTun, loopbackUTun])
        XCTAssertEqual(peers.map(\.ip), ["198.18.0.2", "10.7.0.1"])
        XCTAssertEqual(peers.last?.tunnelName, "utun4")
        XCTAssertEqual(peers.last?.isFallback, true)

        let selfIsPeer = LocalVPNTunnelPolicy.TunnelDescriptor(
            name: "utun6",
            ipv4Addresses: ["10.7.0.1"],
            ipv6Count: 0,
            routes: [],
            linkLayerDestinationIPv4: nil
        )
        XCTAssertTrue(LocalVPNTunnelPolicy.resolveCandidatePeers(from: [selfIsPeer]).isEmpty)
    }

    func testDefaultProbeTimeoutAndDetailedTCPProbeOutcome() throws {
        XCTAssertGreaterThanOrEqual(MinimuxerConstants.defaultTCPProbeTimeoutMs, 1000)

        // Bind an ephemeral TCP listener on 127.0.0.1 to test reachable + closed port errno.
        let serverFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(serverFD, 0)
        var serverClosed = false
        defer { if !serverClosed { Darwin.close(serverFD) } }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindRes, 0)
        XCTAssertEqual(Darwin.listen(serverFD, 1), 0)

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(serverFD, $0, &boundLen)
            }
        }
        XCTAssertEqual(nameRes, 0)
        let port = UInt16(bigEndian: boundAddr.sin_port)

        let openOutcome = NetworkUtils.probeTCP(ip: "127.0.0.1", port: port, timeoutMs: 1000)
        XCTAssertTrue(openOutcome.reachable)
        XCTAssertNil(openOutcome.errnoCode)

        // Close listener and confirm closed port reports ECONNREFUSED.
        Darwin.close(serverFD)
        serverClosed = true
        let closedOutcome = NetworkUtils.probeTCP(ip: "127.0.0.1", port: port, timeoutMs: 1000)
        XCTAssertFalse(closedOutcome.reachable)
        XCTAssertEqual(closedOutcome.errnoCode, ECONNREFUSED)
        XCTAssertTrue(closedOutcome.compactDescription.contains("errno=\(ECONNREFUSED)"))
    }
}
