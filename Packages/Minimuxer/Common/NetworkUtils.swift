//
//  NetworkUtils.swift
//  MinimuxerCommon
//
//  Created by Magesh K on 23/08/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation

public struct TCPProbeResult: Equatable, Sendable {
    public let ip: String
    public let port: UInt16
    public let reachable: Bool
    public let errnoCode: Int32?
    public let reason: String
    public let elapsedMs: Int

    public init(ip: String, port: UInt16, reachable: Bool, errnoCode: Int32?, reason: String, elapsedMs: Int) {
        self.ip = ip
        self.port = port
        self.reachable = reachable
        self.errnoCode = errnoCode
        self.reason = reason
        self.elapsedMs = elapsedMs
    }

    public var compactDescription: String {
        if reachable {
            return "\(ip):\(port)->ok(\(elapsedMs)ms)"
        }
        if let errnoCode {
            return "\(ip):\(port)->errno=\(errnoCode)(\(reason),\(elapsedMs)ms)"
        }
        return "\(ip):\(port)->\(reason)(\(elapsedMs)ms)"
    }
}

public enum NetworkUtils {
    private static func posixErrorMessage(_ code: Int32) -> String {
        guard let ptr = strerror(code) else { return "error \(code)" }
        return String(cString: ptr)
    }

    // Probes whether a TCP port is open on IPv4 or IPv6 with a timeout and returns detailed result.
    public static func probeTCP(ip: String, port: UInt16, timeoutMs: Int = MinimuxerConstants.defaultTCPProbeTimeoutMs) -> TCPProbeResult {
        guard !ip.isEmpty else {
            verboseLog("[minimuxer] [net] testTCP empty IP address")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: nil, reason: "empty_ip", elapsedMs: 0)
        }
        guard !ip.contains("/") else {
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) invalid IP format (contains subnet/CIDR slash)")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: nil, reason: "invalid_cidr", elapsedMs: 0)
        }

        let startTime = CFAbsoluteTimeGetCurrent()
        let isIPv6 = ip.contains(":")
        var addr4 = sockaddr_in()
        var addr6 = sockaddr_in6()

        if isIPv6 {
            var cleanIp = ip
            if let scopeRange = cleanIp.range(of: "%") {
                let ifaceName = String(cleanIp[scopeRange.upperBound...])
                cleanIp = String(cleanIp[..<scopeRange.lowerBound])
                addr6.sin6_scope_id = if_nametoindex(ifaceName)
            } else if cleanIp.lowercased().hasPrefix("fe80:") {
                let en0Idx = if_nametoindex("en0")
                if en0Idx != 0 {
                    addr6.sin6_scope_id = en0Idx
                } else {
                    let awdl0Idx = if_nametoindex("awdl0")
                    addr6.sin6_scope_id = awdl0Idx != 0 ? awdl0Idx : if_nametoindex("lo0")
                }
            }

            guard inet_pton(AF_INET6, cleanIp, &addr6.sin6_addr) == 1 else {
                verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) invalid IPv6 address")
                return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: nil, reason: "invalid_ipv6", elapsedMs: 0)
            }
            #if os(macOS) || os(iOS)
            addr6.sin6_len = __uint8_t(MemoryLayout<sockaddr_in6>.size)
            #endif
            addr6.sin6_family = sa_family_t(AF_INET6)
            addr6.sin6_port = port.bigEndian
        } else {
            guard inet_pton(AF_INET, ip, &addr4.sin_addr) == 1 else {
                verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) invalid IPv4 address")
                return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: nil, reason: "invalid_ipv4", elapsedMs: 0)
            }
            #if os(macOS) || os(iOS)
            addr4.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
            #endif
            addr4.sin_family = sa_family_t(AF_INET)
            addr4.sin_port = port.bigEndian
        }

        let family = isIPv6 ? AF_INET6 : AF_INET
        let fd = socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) socket creation failed (errno=\(err))")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: err, reason: posixErrorMessage(err), elapsedMs: 0)
        }
        defer { close(fd) }

        // Non-blocking mode
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let connectResult: Int32
        if isIPv6 {
            connectResult = withUnsafePointer(to: &addr6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        } else {
            connectResult = withUnsafePointer(to: &addr4) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        if connectResult == 0 {
            let elapsedMs = Int((CFAbsoluteTimeGetCurrent() - startTime) * 1000)
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> connected immediately (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: true, errnoCode: nil, reason: "connected", elapsedMs: elapsedMs)
        }

        let connectErrno = errno
        if connectErrno != EINPROGRESS {
            let elapsedMs = Int((CFAbsoluteTimeGetCurrent() - startTime) * 1000)
            let msg = posixErrorMessage(connectErrno)
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> connect failed errno=\(connectErrno) (\(msg)) (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: connectErrno, reason: msg, elapsedMs: elapsedMs)
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let result = poll(&pfd, 1, Int32(timeoutMs))
        let elapsedMs = Int((CFAbsoluteTimeGetCurrent() - startTime) * 1000)

        if result == 0 {
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> failed: timed out (\(timeoutMs)ms) (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: ETIMEDOUT, reason: "timeout", elapsedMs: elapsedMs)
        }

        if result < 0 {
            let pollErrno = errno
            let msg = posixErrorMessage(pollErrno)
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> poll failed errno=\(pollErrno) (\(msg)) (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: pollErrno, reason: msg, elapsedMs: elapsedMs)
        }

        var socketError: Int32 = 0
        var errorLen = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLen)

        let hasOutput = (pfd.revents & Int16(POLLOUT)) != 0
        let hasError = (pfd.revents & (Int16(POLLERR) | Int16(POLLHUP) | Int16(POLLNVAL))) != 0

        if hasOutput && !hasError && socketError == 0 {
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> connected (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: true, errnoCode: nil, reason: "connected", elapsedMs: elapsedMs)
        }

        if socketError != 0 {
            let msg = posixErrorMessage(socketError)
            verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> socket error \(socketError) (\(msg)) (took \(elapsedMs)ms)")
            return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: socketError, reason: msg, elapsedMs: elapsedMs)
        }

        let reason = "poll_err_0x\(String(pfd.revents, radix: 16))"
        verboseLog("[minimuxer] [net] testTCP(\(ip):\(port)) -> failed: \(reason) (took \(elapsedMs)ms)")
        return TCPProbeResult(ip: ip, port: port, reachable: false, errnoCode: nil, reason: reason, elapsedMs: elapsedMs)
    }

    // Probes whether a TCP port is open on IPv4 or IPv6 with a timeout
    public static func testTCP(ip: String, port: UInt16, timeoutMs: Int = MinimuxerConstants.defaultTCPProbeTimeoutMs) -> Bool {
        probeTCP(ip: ip, port: port, timeoutMs: timeoutMs).reachable
    }
}
