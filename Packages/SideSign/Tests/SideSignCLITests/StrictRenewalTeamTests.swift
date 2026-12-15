import SideSign
import Testing
@testable import SideSignCLI

struct StrictRenewalTeamTests {
    private let requiredID = "TEAM123456"
    private let other = Team(identifier: "OTHERTEAM1", name: "Other", type: .free)

    @Test func selectsTargetEvenWhenAnotherTeamIsFirst() throws {
        let target = Team(identifier: requiredID, name: "Target", type: .free)
        let selected = try CommandHandler.strictRenewalTeam(in: [other, target], requestedID: nil)
        #expect(selected == target)
    }

    @Test func rejectsMissingAndEmptyTeamLists() {
        for teams in [[other], []] {
            #expect(throws: CLIError.self) {
                _ = try CommandHandler.strictRenewalTeam(in: teams, requestedID: requiredID)
            }
        }
    }

    @Test func rejectsConflictingExplicitTeam() {
        let target = Team(identifier: requiredID, name: "Target", type: .free)
        #expect(throws: CLIError.self) {
            _ = try CommandHandler.strictRenewalTeam(in: [other, target], requestedID: other.identifier)
        }
    }

    @Test func rejectsDuplicateServerTeams() {
        let target = Team(identifier: requiredID, name: "Target", type: .free)
        #expect(throws: CLIError.self) {
            _ = try CommandHandler.strictRenewalTeam(in: [target, target], requestedID: requiredID)
        }
    }

    @Test func parsesPinnedTeamBeforeAnySessionExists() throws {
        let parsed = try PortalCommandsParser.parseOptions(args: ["--using-team-id", requiredID])
        #expect(parsed.options.teamID == requiredID)
        #expect(throws: CLIError.self) {
            _ = try PortalCommandsParser.parseOptions(args: ["--using-team-id", other.identifier])
        }
    }

    @Test func requiresFullCertificateFingerprintBeforePreparingProfileRequest() {
        let arguments = [
            "create", "--bundle-id", "com.sanjstudio.strictrenewal",
            "--type", "ios", "--cert-id", "certificate", "--device-id", "device"
        ]
        let options = PortalOptions(teamID: requiredID)
        #expect(throws: CLIError.self) {
            _ = try PortalCommandsParser.parseProfiles(subArgs: arguments, opts: options)
        }
        #expect(throws: CLIError.self) {
            _ = try PortalCommandsParser.parseProfiles(subArgs: arguments + ["--cert-sha256", "1234"], opts: options)
        }
        #expect(throws: Never.self) {
            _ = try PortalCommandsParser.parseProfiles(
                subArgs: arguments + ["--cert-sha256", String(repeating: "AA", count: 32)], opts: options
            )
        }
    }

    @Test func reusesExistingAppIDWithoutSubmittingRegistration() async throws {
        let existing = AppID(identifier: "existing", name: "Strict Renewal", bundleIdentifier: "com.sanjstudio.strictrenewal")
        let result = try await CommandHandler.registerStrictRenewalAppID(bundleID: existing.bundleIdentifier) {
            [existing]
        } register: {
            Issue.record("Registration must not be called when the App ID exists.")
            return existing
        }
        #expect(result.appID.identifier == existing.identifier)
        #expect(!result.created)
    }

    @Test func registersMissingAppIDOnlyOnce() async throws {
        let created = AppID(identifier: "new", name: "Strict Renewal", bundleIdentifier: "com.sanjstudio.strictrenewal")
        var registrations = 0
        let result = try await CommandHandler.registerStrictRenewalAppID(bundleID: created.bundleIdentifier) {
            []
        } register: {
            registrations += 1
            return created
        }
        #expect(registrations == 1)
        #expect(result.appID.identifier == created.identifier)
        #expect(result.created)
    }

    @Test func rejectsOtherBundleIDsBeforeRequestingAnything() async {
        await #expect(throws: CLIError.self) {
            _ = try await CommandHandler.registerStrictRenewalAppID(bundleID: "org.example.other") {
                Issue.record("An out-of-scope Bundle ID must fail before lookup.")
                return []
            } register: {
                Issue.record("An out-of-scope Bundle ID must fail before registration.")
                return AppID(identifier: "other", name: "Other", bundleIdentifier: "org.example.other")
            }
        }
    }

    @Test func rejectsAmbiguousExistingIDsAndAnUnexpectedRegistrationResult() async {
        let target = AppID(identifier: "target", name: "Strict Renewal", bundleIdentifier: "com.sanjstudio.strictrenewal")
        let other = AppID(identifier: "other", name: "Other", bundleIdentifier: "org.example.other")
        await #expect(throws: CLIError.self) {
            _ = try await CommandHandler.registerStrictRenewalAppID(bundleID: target.bundleIdentifier) {
                [target, target]
            } register: {
                Issue.record("An ambiguous App ID must fail before registration.")
                return target
            }
        }
        await #expect(throws: CLIError.self) {
            _ = try await CommandHandler.registerStrictRenewalAppID(bundleID: target.bundleIdentifier) {
                []
            } register: {
                other
            }
        }
    }
}
