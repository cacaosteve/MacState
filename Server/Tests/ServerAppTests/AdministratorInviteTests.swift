import XCTest
import Vapor
@testable import ServerApp

final class AdministratorInviteTests: XCTestCase {
    func testAdministratorPageExplainsOutOfBandInviteAndEscapesAccounts() {
        let admin = Administrator(email: "<admin@example.test>", passwordHash: "hash")
        admin.id = UUID()
        let invite = AdministratorInviteSummary(id: UUID(), email: "<new@example.test>", role: "administrator",
            createdAt: Date(timeIntervalSince1970: 1_000), expiresAt: Date().addingTimeInterval(3600),
            consumedAt: nil, revokedAt: nil, createdByEmail: "<admin@example.test>")
        let html = Pages.administrators([admin], invites: [invite], accessEvents: [], currentAdminID: admin.id!, csrf: "csrf-value").body.string ?? ""
        XCTAssertTrue(html.contains("action=\"/administrators/invites\""))
        XCTAssertTrue(html.contains("name=\"csrf\" value=\"csrf-value\""))
        XCTAssertTrue(html.contains("&lt;admin@example.test&gt;"))
        XCTAssertTrue(html.contains("&lt;new@example.test&gt;"))
        XCTAssertFalse(html.contains("<admin@example.test>"))
        XCTAssertTrue(html.contains("does not send email"))
        XCTAssertTrue(html.contains("full access"))
        XCTAssertTrue(html.contains("Current account"))
        XCTAssertFalse(html.contains("/administrators/\(admin.id!.uuidString)/disable"))
    }

    func testAdministratorPageOffersDisableAndEnableOnlyForOtherAccounts() {
        let current = Administrator(email: "current@example.test", passwordHash: "hash")
        let other = Administrator(email: "other@example.test", passwordHash: "hash")
        let disabled = Administrator(email: "disabled@example.test", passwordHash: "hash")
        current.id = UUID(); other.id = UUID(); disabled.id = UUID()
        disabled.disabledAt = Date(timeIntervalSince1970: 1_000)
        disabled.disabledBy = current.id
        let event = AdministratorAccessEvent(id: 1, targetEmail: "<target@example.test>", actorEmail: "<actor@example.test>", action: "disabled", oldRole: nil, newRole: nil, changedAt: Date(timeIntervalSince1970: 1_000))
        let html = Pages.administrators([current, other, disabled], invites: [], accessEvents: [event], currentAdminID: current.id!, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("/administrators/\(other.id!.uuidString)/disable"))
        XCTAssertTrue(html.contains("/administrators/\(disabled.id!.uuidString)/enable"))
        XCTAssertFalse(html.contains("/administrators/\(current.id!.uuidString)/disable"))
        XCTAssertFalse(html.contains("/administrators/\(current.id!.uuidString)/enable"))
        XCTAssertTrue(html.contains("Disabled"))
        XCTAssertTrue(html.contains("at least one active administrator must remain"))
        XCTAssertTrue(html.contains("&lt;actor@example.test&gt; disabled &lt;target@example.test&gt;"))
        XCTAssertFalse(html.contains("<actor@example.test>"))
    }

    func testAdministratorPageEscapesAndDisplaysRoleChanges() {
        let current = Administrator(email: "current@example.test", passwordHash: "hash")
        current.id = UUID()
        let event = AdministratorAccessEvent(id: 2, targetEmail: "<target@example.test>",
            actorEmail: "<actor@example.test>", action: "role_changed", oldRole: "viewer",
            newRole: "administrator", changedAt: Date(timeIntervalSince1970: 1_000))
        let html = Pages.administrators([current], invites: [], accessEvents: [event],
            currentAdminID: current.id!, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("&lt;actor@example.test&gt; changed role from viewer to administrator for &lt;target@example.test&gt;"))
        XCTAssertFalse(html.contains("<actor@example.test>"))
    }

    func testAdministratorHistoryLabelsMFAEventsWithoutDisplayingFactorValues() {
        let admin = Administrator(email: "admin@example.test", passwordHash: "hash")
        admin.id = UUID()
        let events = [
            AdministratorAccessEvent(id: 1, targetEmail: admin.email, actorEmail: admin.email,
                action: "mfa_enabled", oldRole: nil, newRole: nil, changedAt: Date(timeIntervalSince1970: 1_000)),
            AdministratorAccessEvent(id: 2, targetEmail: admin.email, actorEmail: admin.email,
                action: "recovery_code_used", oldRole: nil, newRole: nil, changedAt: Date(timeIntervalSince1970: 2_000)),
            AdministratorAccessEvent(id: 3, targetEmail: admin.email, actorEmail: admin.email,
                action: "mfa_disabled", oldRole: nil, newRole: nil, changedAt: Date(timeIntervalSince1970: 3_000))
        ]
        let html = Pages.administrators([admin], invites: [], accessEvents: events,
            currentAdminID: admin.id!, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("enabled MFA"))
        XCTAssertTrue(html.contains("used a recovery code"))
        XCTAssertTrue(html.contains("disabled MFA"))
        XCTAssertTrue(html.contains("Latest 100 events; records expire after 365 days"))
        XCTAssertTrue(html.contains("at most 10,000"))
        XCTAssertFalse(html.contains("ABCD-1234-EFAB-5678-ABCD-1234"))
    }

    func testViewerAdministratorPageDoesNotRenderManagementForms() {
        let viewer = Administrator(email: "viewer@example.test", passwordHash: "hash", role: "viewer")
        let other = Administrator(email: "other@example.test", passwordHash: "hash")
        viewer.id = UUID(); other.id = UUID()
        let html = Pages.administrators([viewer, other], invites: [], accessEvents: [],
                                        currentAdminID: viewer.id!, canManage: false, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("Viewer · read-only"))
        XCTAssertFalse(html.contains("action=\"/administrators/invites\""))
        XCTAssertFalse(html.contains("/administrators/\(other.id!.uuidString)/disable"))
        XCTAssertFalse(html.contains("/administrators/\(other.id!.uuidString)/enable"))
        XCTAssertFalse(html.contains("Administrator access history"))
        XCTAssertFalse(html.contains("/administrators/mfa-policy"))
    }

    func testAdministratorCanToggleRequiredMFAOnlyAfterPreconditionsAreMet() {
        let admin = Administrator(email: "admin@example.test", passwordHash: "hash")
        admin.id = UUID()
        let html = Pages.administrators([admin], invites: [], accessEvents: [], mfaRequired: false,
            currentAdminID: admin.id!, csrf: "csrf-value").body.string ?? ""
        XCTAssertTrue(html.contains("action=\"/administrators/mfa-policy\""))
        XCTAssertTrue(html.contains("value=\"true\""))
        XCTAssertTrue(html.contains("every active administrator must have MFA enabled"))
        XCTAssertTrue(html.contains("Invite new teammates as viewers first"))
    }

    func testRequiredMFAHidesDisableActionAndExplainsTheAdministratorPolicy() {
        let account = Pages.account(csrf: "csrf-value", mfaEnabled: true, mfaRequired: true).body.string ?? ""
        XCTAssertTrue(account.contains("server requires MFA for every administrator"))
        XCTAssertFalse(account.contains("action=\"/account/mfa/disable\""))
    }

    func testRequiredMFAPolicyOffersViewerOnlyInvites() {
        let admin = Administrator(email: "admin@example.test", passwordHash: "hash")
        admin.id = UUID()
        let html = Pages.administrators([admin], invites: [], accessEvents: [], mfaRequired: true,
            currentAdminID: admin.id!, csrf: "csrf-value").body.string ?? ""
        XCTAssertTrue(html.contains("Invite as a viewer, have them enable MFA"))
        XCTAssertTrue(html.contains("<option value=\"viewer\" selected>Viewer · read-only</option>"))
        XCTAssertFalse(html.contains("<option value=\"administrator\">"))
    }

    func testInviteAcceptanceFormKeepsTokenOutOfTheURL() {
        let html = Pages.acceptAdministratorInvite(csrf: "csrf-value").body.string ?? ""
        XCTAssertTrue(html.contains("action=\"/invite\""))
        XCTAssertTrue(html.contains("name=\"token\""))
        XCTAssertTrue(html.contains("name=\"password\""))
        XCTAssertTrue(html.contains("name=\"confirmPassword\""))
        XCTAssertFalse(html.contains("/invite/"))
    }

    func testMFAFormsExposeOnlyTheIntendedAccountAndChallengeActions() {
        let account = Pages.account(csrf: "csrf-value")
        let enabled = Pages.account(csrf: "csrf-value", mfaEnabled: true)
        let challenge = Pages.loginMFA(csrf: "challenge-csrf")
        let setup = Pages.mfaSetup(csrf: "csrf-value", secret: "ABC234", uri: "otpauth://totp/MacState:test?secret=ABC234")
        let codes = Pages.recoveryCodes(csrf: "csrf-value", codes: ["ABCD-1234-EFAB-5678-ABCD-1234"])
        XCTAssertTrue(account.body.string?.contains("action=\"/account/mfa/setup\"") == true)
        XCTAssertTrue(account.body.string?.contains("name=\"currentPassword\"") == true)
        XCTAssertTrue(enabled.body.string?.contains("action=\"/account/mfa/disable\"") == true)
        XCTAssertTrue(challenge.body.string?.contains("action=\"/login/mfa\"") == true)
        XCTAssertTrue(challenge.body.string?.contains("name=\"code\"") == true)
        XCTAssertFalse(challenge.body.string?.contains("name=\"password\"") == true)
        XCTAssertTrue(setup.body.string?.contains("otpauth://totp/MacState:test?secret=ABC234") == true)
        XCTAssertTrue(codes.body.string?.contains("Shown once") == true)
        XCTAssertTrue(codes.body.string?.contains("ABCD-1234-EFAB-5678-ABCD-1234") == true)
    }
}
