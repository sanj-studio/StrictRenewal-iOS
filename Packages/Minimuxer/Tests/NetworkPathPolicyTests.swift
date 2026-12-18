import Network
import XCTest
@testable import Minimuxer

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
}
