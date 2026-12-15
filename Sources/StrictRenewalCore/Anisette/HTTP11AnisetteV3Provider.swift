import AnisetteKit
import Foundation
import Network
import Security
import SideSign

public struct V3ClientInfo: Codable, Equatable, Sendable {
    public let clientInfo: String
    public let userAgent: String

    enum CodingKeys: String, CodingKey {
        case clientInfo = "client_info"
        case userAgent = "user_agent"
    }

    public init(clientInfo: String, userAgent: String) {
        self.clientInfo = clientInfo
        self.userAgent = userAgent
    }
}

public enum AnisetteV3TransportError: Error, LocalizedError, Equatable, Sendable {
    case insecureServerURL
    case invalidEndpoint(String)
    case redirectRejected
    case badHTTPStatus(Int)
    case missingClientInfo
    case webSocketFailed(String)
    case protocolMismatch(String)

    public var errorDescription: String? {
        switch self {
        case .insecureServerURL: CoreL10n.tr("Anisette V3 服务器必须使用 HTTPS。", "Anisette V3 server URL must use HTTPS.")
        case .invalidEndpoint(let path): CoreL10n.tr("无效的 Anisette V3 接口路径：\(path)", "Invalid Anisette V3 endpoint path: \(path)")
        case .redirectRejected: CoreL10n.tr("已拒绝 Anisette V3 重定向，保持严格节点隔离。", "Anisette V3 redirect rejected.")
        case .badHTTPStatus(let code): CoreL10n.tr("Anisette V3 返回异常 HTTP 状态码：\(code)", "Anisette V3 returned unexpected HTTP status: \(code)")
        case .missingClientInfo: CoreL10n.tr("Anisette V3 未返回有效的 client_info 或 user_agent。", "Anisette V3 did not return valid client_info or user_agent.")
        case .webSocketFailed(let detail): CoreL10n.tr("Anisette V3 HTTP/1.1 WebSocket 握手失败：\(detail)", "Anisette V3 HTTP/1.1 WebSocket handshake failed: \(detail)")
        case .protocolMismatch(let detail): CoreL10n.tr("Anisette V3 协议响应异常：\(detail)", "Anisette V3 protocol response mismatch: \(detail)")
        }
    }
}

private final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Strict Anisette V3 provider that forces HTTP/1.1 ALPN for WebSocket upgrades
/// via Network.framework, preventing HTTP/2 or HTTP/3 negotiation failures (-1011)
/// on Caddy/reverse-proxied V3 servers.
public struct HTTP11AnisetteV3Provider: AnisetteDataProvider, Sendable {
    public var requiresLocalLibraries: Bool { false }
    public let serverURL: URL
    public let timeoutSeconds: TimeInterval

    private static let sessionManager = ProvisioningConnectionManager()
    private static let noRedirectDelegate = NoRedirectSessionDelegate()

    public init(serverURL: URL, timeoutSeconds: TimeInterval = 20) throws {
        guard serverURL.scheme?.lowercased() == "https",
              let host = serverURL.host, !host.isEmpty else {
            throw AnisetteV3TransportError.insecureServerURL
        }
        self.serverURL = serverURL
        self.timeoutSeconds = timeoutSeconds
    }

    public func fetchClientInfo() async throws -> V3ClientInfo {
        let url = try endpointURL(path: "v3/client_info")
        let maxAttempts = 3
        var lastError: any Error = AnisetteV3TransportError.badHTTPStatus(-1)

        for attempt in 1...maxAttempts {
            var request = URLRequest(url: url, timeoutInterval: min(timeoutSeconds, 10))
            request.httpMethod = "GET"
            request.cachePolicy = .reloadIgnoringLocalCacheData
            request.setValue("application/json", forHTTPHeaderField: "Accept")

            do {
                let (data, response) = try await performStrictHTTP(request)
                guard (200...299).contains(response.statusCode) else {
                    throw AnisetteV3TransportError.badHTTPStatus(response.statusCode)
                }
                let decoded = try JSONDecoder().decode(V3ClientInfo.self, from: data)
                guard !decoded.clientInfo.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      !decoded.userAgent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw AnisetteV3TransportError.missingClientInfo
                }
                return decoded
            } catch {
                lastError = error
                if attempt < maxAttempts {
                    try? await Task.sleep(nanoseconds: UInt64(attempt) * 500_000_000)
                }
            }
        }
        throw lastError
    }

    /// Verifies that the V3 server accepts an HTTP/1.1 WebSocket upgrade and sends
    /// the initial `GiveIdentifier` prompt without sending any account or device data.
    public func probeProvisioningHandshake() async throws -> String {
        let connection = try await openProvisioningWebSocket()
        defer { connection.close() }
        let json = try await connection.receiveJSON()
        guard let result = json["result"] as? String else {
            throw AnisetteV3TransportError.protocolMismatch("Missing result in initial WebSocket frame")
        }
        return result
    }

    public func getAnisetteHeaders(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        adiPb: [UInt8]
    ) async throws -> AnisetteDataResponse {
        guard !adiPb.isEmpty else {
            throw AnisetteV3TransportError.protocolMismatch("Missing adi_pb for strict V3 get_headers")
        }
        let cleanIdentifier = identifier.map { String(format: "%02x", $0) }.joined()
        let url = try endpointURL(path: "v3/get_headers")
        let payloadData = try JSONSerialization.data(withJSONObject: [
            "identifier": cleanIdentifier,
            "adi_pb": Data(adiPb).base64EncodedString()
        ])

        var lastError: any Error = AnisetteV3TransportError.badHTTPStatus(-1)
        for attempt in 1...2 {
            var request = URLRequest(url: url, timeoutInterval: min(timeoutSeconds, 15))
            request.httpMethod = "POST"
            request.cachePolicy = .reloadIgnoringLocalCacheData
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.httpBody = payloadData

            do {
                let (data, response) = try await performStrictHTTP(request)
                guard (200...299).contains(response.statusCode) else {
                    throw AnisetteV3TransportError.badHTTPStatus(response.statusCode)
                }
                guard let json = try JSONSerialization.jsonObject(with: data) as? [String: String] else {
                    throw AnisetteError.invalidAnisetteData
                }
                if json["result"] == "GetHeadersError" {
                    let msg = json["message"] ?? "GetHeadersError"
                    throw AnisetteError.badServerResponse(statusCode: -1, payload: msg)
                }
                return try AnisetteDataResponse(from: json)
            } catch {
                lastError = error
                if attempt < 2 {
                    try? await Task.sleep(nanoseconds: 500_000_000)
                }
            }
        }
        throw lastError
    }

    public func startProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        spim: [UInt8]
    ) async throws -> (cpim: Data, session: UInt32) {
        let connection = try await openProvisioningWebSocket()
        let cleanIdentifier = identifier.map { String(format: "%02x", $0) }.joined()

        do {
            while true {
                let json = try await connection.receiveJSON()
                guard let result = json["result"] as? String else {
                    throw AnisetteV3TransportError.protocolMismatch("Missing result in WebSocket frame")
                }
                switch result {
                case "GiveIdentifier":
                    try await connection.sendJSON(["identifier": cleanIdentifier])
                case "GiveStartProvisioningData":
                    try await connection.sendJSON(["spim": Data(spim).base64EncodedString()])
                case "GiveEndProvisioningData":
                    guard let cpimBase64 = json["cpim"] as? String,
                          let cpimData = Data(base64Encoded: cpimBase64) else {
                        throw AnisetteV3TransportError.protocolMismatch("Missing or invalid cpim")
                    }
                    let sessionID = Self.sessionManager.store(connection)
                    return (cpimData, sessionID)
                default:
                    let msg = json["message"] as? String ?? result
                    throw AnisetteError.badServerResponse(statusCode: -1, payload: "Unexpected provisioning step: \(msg)")
                }
            }
        } catch {
            connection.close()
            throw error
        }
    }

    public func endProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        session: UInt32,
        ptm: [UInt8],
        tk: [UInt8]
    ) async throws -> Data {
        guard let connection = Self.sessionManager.retrieve(for: session) else {
            throw AnisetteV3TransportError.protocolMismatch("Active provisioning session \(session) not found")
        }
        defer { connection.close() }

        try await connection.sendJSON([
            "ptm": Data(ptm).base64EncodedString(),
            "tk": Data(tk).base64EncodedString()
        ])

        while true {
            let json = try await connection.receiveJSON()
            guard let result = json["result"] as? String else {
                throw AnisetteV3TransportError.protocolMismatch("Missing result in endProvision frame")
            }
            switch result {
            case "ProvisioningSuccess":
                guard let adiPbStr = json["adi_pb"] as? String,
                      let adiPbData = Data(base64Encoded: adiPbStr), !adiPbData.isEmpty else {
                    throw AnisetteV3TransportError.protocolMismatch("Missing or invalid adi_pb")
                }
                return adiPbData
            default:
                let msg = json["message"] as? String ?? result
                throw AnisetteError.badServerResponse(statusCode: -1, payload: "Provisioning end error: \(msg)")
            }
        }
    }

    func endpointURL(path: String) throws -> URL {
        let trimmed = serverURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: "\(trimmed)/\(path)") else {
            throw AnisetteV3TransportError.invalidEndpoint(path)
        }
        return url
    }

    private func performStrictHTTP(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        let session = URLSession(configuration: config, delegate: Self.noRedirectDelegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AnisetteV3TransportError.badHTTPStatus(-1)
        }
        if (300...399).contains(http.statusCode) {
            throw AnisetteV3TransportError.redirectRejected
        }
        return (data, http)
    }

    private func openProvisioningWebSocket() async throws -> HTTP11WebSocketConnection {
        let httpURL = try endpointURL(path: "v3/provisioning_session")
        var components = URLComponents(url: httpURL, resolvingAgainstBaseURL: true)
        components?.scheme = "wss"
        guard let wsURL = components?.url else {
            throw AnisetteV3TransportError.invalidEndpoint("v3/provisioning_session")
        }
        return try await HTTP11WebSocketConnection.connect(to: wsURL, timeoutSeconds: timeoutSeconds)
    }
}

private final class ProvisioningConnectionManager: @unchecked Sendable {
    private let lock = NSLock()
    private var counter: UInt32 = 0
    private var sessions: [UInt32: HTTP11WebSocketConnection] = [:]

    func store(_ connection: HTTP11WebSocketConnection) -> UInt32 {
        lock.withLock {
            counter &+= 1
            if counter == 0 { counter = 1 }
            sessions[counter] = connection
            return counter
        }
    }

    func retrieve(for id: UInt32) -> HTTP11WebSocketConnection? {
        lock.withLock { sessions.removeValue(forKey: id) }
    }
}

private final class HTTP11WebSocketConnection: @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "strictrenewal.anisette.v3.ws")

    private init(connection: NWConnection) {
        self.connection = connection
    }

    static func connect(to url: URL, timeoutSeconds: TimeInterval) async throws -> HTTP11WebSocketConnection {
        let tlsOptions = NWProtocolTLS.Options()
        // Force ALPN http/1.1 so Network.framework never negotiates HTTP/2 or HTTP/3
        // for the WebSocket upgrade, preserving full system TLS verification.
        sec_protocol_options_add_tls_application_protocol(tlsOptions.securityProtocolOptions, "http/1.1")

        let wsOptions = NWProtocolWebSocket.Options(.version13)
        wsOptions.autoReplyPing = true

        let parameters = NWParameters(tls: tlsOptions)
        parameters.defaultProtocolStack.applicationProtocols.insert(wsOptions, at: 0)

        let connection = NWConnection(to: .url(url), using: parameters)
        let wrapper = HTTP11WebSocketConnection(connection: connection)

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let gate = HandshakeGate(continuation: continuation)

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    gate.complete(.success(()))
                case .failed(let error):
                    gate.complete(.failure(AnisetteV3TransportError.webSocketFailed(error.localizedDescription)))
                case .cancelled:
                    gate.complete(.failure(AnisetteV3TransportError.webSocketFailed("Connection cancelled")))
                default:
                    break
                }
            }

            wrapper.queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                gate.complete(.failure(AnisetteV3TransportError.webSocketFailed("Handshake timed out")))
            }

            connection.start(queue: wrapper.queue)
        }

        return wrapper
    }

    func sendJSON(_ dict: [String: String]) async throws {
        let data = try JSONSerialization.data(withJSONObject: dict)
        let metadata = NWProtocolWebSocket.Metadata(opcode: .text)
        let context = NWConnection.ContentContext(identifier: "ws-text", metadata: [metadata])

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(content: data, contentContext: context, isComplete: true, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: AnisetteV3TransportError.webSocketFailed(error.localizedDescription))
                } else {
                    continuation.resume()
                }
            })
        }
    }

    func receiveJSON() async throws -> [String: Any] {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<[String: Any], any Error>) in
            connection.receiveMessage { data, _, _, error in
                if let error {
                    continuation.resume(throwing: AnisetteV3TransportError.webSocketFailed(error.localizedDescription))
                    return
                }
                guard let data,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    continuation.resume(throwing: AnisetteError.invalidAnisetteData)
                    return
                }
                continuation.resume(returning: json)
            }
        }
    }

    func close() {
        connection.cancel()
    }
}

private final class HandshakeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private let continuation: CheckedContinuation<Void, any Error>

    init(continuation: CheckedContinuation<Void, any Error>) {
        self.continuation = continuation
    }

    func complete(_ result: Result<Void, any Error>) {
        lock.lock()
        defer { lock.unlock() }
        guard !resumed else { return }
        resumed = true
        continuation.resume(with: result)
    }
}
