import Foundation
import Testing
@testable import SideSign

struct AuthenticationDiagnosticTests {
    @Test func preservesHTTPAndProtocolCodesWithoutResponseContent() throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "Response": ["Status": ["ec": "-21669", "hsc": 409, "em": "sensitive fixture"]],
            "security-code": "123456",
            "token": "synthetic token"
        ])
        let event = AuthenticationDiagnostic.response(phase: .srpComplete, httpStatus: 403, body: body)
        #expect(event.httpStatus == 403)
        #expect(event.appleErrorCode == -21669)
        #expect(event.appleStatusCode == 409)
        #expect(event.description == "AUTH_DIAGNOSTIC phase=srp-complete http=403 apple=-21669 apple-status=409")
    }

    @Test func keepsTheTrustedDeviceVerificationHTTPStatusWhenAppleReturnsHTML() {
        let event = AuthenticationDiagnostic.response(
            phase: .trustedDeviceCodeVerification, httpStatus: 434, body: Data("<html>private body</html>".utf8)
        )
        #expect(event.description == "AUTH_DIAGNOSTIC phase=trusted-device-code-verification http=434")
    }

    @Test func separatesSMSDeliveryFromCodeSubmission() throws {
        let body = try PropertyListSerialization.data(
            fromPropertyList: ["ec": -21668, "em": "sensitive fixture"], format: .xml, options: 0
        )
        let delivery = AuthenticationDiagnostic.response(phase: .smsCodeRequest, httpStatus: 403, body: body)
        let submission = AuthenticationDiagnostic.response(phase: .smsCodeVerification, httpStatus: 429, body: body)
        #expect(delivery.description == "AUTH_DIAGNOSTIC phase=sms-code-request http=403 apple=-21668")
        #expect(submission.description == "AUTH_DIAGNOSTIC phase=sms-code-verification http=429 apple=-21668")
    }

    @Test func reportsTheRealRequestStageForAnHTMLServiceError() async {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ServiceUnavailableFixture.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let recorded = DiagnosticRecorder()
        let portal = DeveloperPortal(session: session) { recorded.append($0) }
        let mockAnisette = AnisetteData(
            machineID: "", oneTimePassword: "", localUserID: "", routingInfo: "", deviceID: "",
            serialNumber: "", clientInfo: "", userAgent: "", clientTime: "", locale: "", timeZone: ""
        )

        await #expect(throws: ServerError.self) {
            _ = try await portal.sendAuthenticationRequest(parameters: [:], anisetteData: mockAnisette, phase: .srpInit)
        }
        #expect(recorded.events == ["AUTH_DIAGNOSTIC phase=srp-init http=503"])
    }
}

private final class DiagnosticRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String] = []
    var events: [String] { lock.withLock { values } }
    func append(_ event: AuthenticationDiagnostic) { lock.withLock { values.append(event.description) } }
}

private final class ServiceUnavailableFixture: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 503, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("<html>private body</html>".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
