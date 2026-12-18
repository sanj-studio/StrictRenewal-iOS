import Network

/// The local tunnel may remain usable even if the general Internet path is down.
enum NetworkPathPolicy {
    static func allowsDeviceProbe(status: NWPath.Status, localVPN: Bool, tunnelPresent: Bool) -> Bool {
        status == .satisfied || (localVPN && tunnelPresent)
    }
}
