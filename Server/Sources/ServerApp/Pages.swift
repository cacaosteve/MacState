import Vapor
import MacStateProtocol

func escape(_ value: String) -> String {
    value.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
        .replacingOccurrences(of: "'", with: "&#39;")
}
enum Pages {
    static let postureScopeDisclosure = "FileVault reports encryption status only; recovery-key escrow is not checked. Firewall reports macOS's global Application Firewall enabled/disabled state only; individual app exceptions and inbound rules are not inspected. MacState reports settings and does not change them."
    static func csrf(_ token: String) -> String { "<input type=\"hidden\" name=\"csrf\" value=\"\(escape(token))\">" }
    static func page(_ title: String, _ content: String, csrf token: String? = nil, status: HTTPResponseStatus = .ok,
                     alertMonitor: Bool = false) -> Response {
        let nav = token.map { "<a href=\"/\">Devices</a><a href=\"/policies\">Policies</a><a href=\"/administrators\">Administrators</a><a href=\"/account\">Account</a><form method=\"post\" action=\"/logout\">\(csrf($0))<button class=\"quiet\">Sign out</button></form>" } ?? ""
        let html = """
        <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>\(escape(title)) · MacState</title><link rel="stylesheet" href="/style.css">\(alertMonitor ? "<script src=\"/alert-monitor.js\" defer></script>" : "")</head><body>
        <header><a class="brand" href="/">◈ MacState <span>Fleet control</span></a><nav>\(nav)</nav></header>
        <main>\(content)</main><footer>MacState · Managed file baseline v1 · Local enforcement continues offline</footer></body></html>
        """
        let response = Response(status: status, body: .init(string: html))
        response.headers.contentType = .html
        return response
    }
    static func login(csrf token: String, error: String? = nil, status: HTTPResponseStatus = .ok) -> Response {
        page("Sign in", """
        <section class="login card"><p class="eyebrow">Administrator access</p><h1>Your Macs.<br>Your approved state.</h1><p class="muted">Sign in to enroll devices and inspect their policy checks.</p>
        \(error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")
        <form method="post" action="/login">\(csrf(token))<label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="72"></label><button>Sign in</button></form></section>
        """, status: status)
    }
    static func loginMFA(csrf token: String, error: String? = nil, status: HTTPResponseStatus = .ok) -> Response {
        page("Authenticator check", """
        <section class="login card"><p class="eyebrow">Second step</p><h1>Verify it’s you</h1><p class="muted">Enter a current authenticator code or an unused recovery code.</p>
        \(error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")
        <form method="post" action="/login/mfa">\(csrf(token))<label>Authenticator or recovery code<input name="code" inputmode="text" autocomplete="one-time-code" required maxlength="29"></label><button>Verify and sign in</button></form></section>
        """, status: status)
    }
    static func account(csrf token: String, mfaEnabled: Bool = false, mfaRequired: Bool = false, error: String? = nil,
                        status: HTTPResponseStatus = .ok) -> Response {
        let mfa = mfaEnabled ? """
        <section class="card narrow"><h2>Multi-factor authentication</h2><p>Authenticator app enabled. Keep your recovery codes available; each code works once.</p>
        \(mfaRequired ? "<p class=\"muted\">Your server requires MFA for every administrator. An administrator must turn off that requirement before this account can disable MFA.</p>" : "<form method=\"post\" action=\"/account/mfa/disable\">\(csrf(token))<label>Current password<input name=\"currentPassword\" type=\"password\" autocomplete=\"current-password\" required maxlength=\"72\"></label><label>Authenticator or recovery code<input name=\"code\" autocomplete=\"one-time-code\" required maxlength=\"29\"></label><button class=\"quiet\">Disable MFA</button></form>")</section>
        """ : """
        <section class="card narrow"><h2>Multi-factor authentication</h2><p>Add an authenticator app to protect administrator sign-in. MacState will show ten recovery codes once after setup.</p>
        <form method="post" action="/account/mfa/setup">\(csrf(token))<label>Current password<input name="currentPassword" type="password" autocomplete="current-password" required maxlength="72"></label><button>Set up authenticator</button></form></section>
        """
        return page("Account", """
        <section class="card narrow"><h1>Change password</h1><p>Use 16–72 UTF-8 bytes. Changing your password signs out all administrator sessions, including this one.</p>
        \(error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")
        <form method="post" action="/account/password">\(csrf(token))<label>Current password<input name="currentPassword" type="password" autocomplete="current-password" required maxlength="72"></label><label>New password<input name="newPassword" type="password" autocomplete="new-password" required maxlength="72"></label><label>Confirm new password<input name="confirmPassword" type="password" autocomplete="new-password" required maxlength="72"></label><button>Change password</button></form></section>
        \(mfa)
        """, csrf: token, status: status)
    }
    static func mfaSetup(csrf token: String, secret: String, uri: String) -> Response {
        page("Set up authenticator", """
        <section class="card narrow"><p class="eyebrow">Authenticator setup</p><h1>Scan or enter this key</h1><p>Add MacState to your authenticator app. If scanning is unavailable, enter the key below manually.</p><p class="secret"><code>\(escape(secret))</code></p><p><a href="\(escape(uri))">Open authenticator app</a></p><p>Confirm with a current six-digit code. The setup key will be replaced if you start setup again.</p>
        <form method="post" action="/account/mfa/confirm">\(csrf(token))<label>Six-digit code<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required maxlength="6"></label><button>Confirm and enable MFA</button></form></section>
        """, csrf: token)
    }
    static func recoveryCodes(csrf token: String, codes: [String]) -> Response {
        let rows = codes.map { "<li><code>\(escape($0))</code></li>" }.joined()
        return page("Recovery codes", """
        <section class="card narrow"><p class="eyebrow">Shown once</p><h1>Save your recovery codes</h1><p>Store these somewhere private and accessible if you lose your authenticator. Each code works once. This page will not show them again.</p><ul class="tokens">\(rows)</ul><a class="button" href="/account">I saved the codes</a></section>
        """, csrf: token)
    }
    static func administrators(_ admins: [Administrator], invites: [AdministratorInviteSummary], accessEvents: [AdministratorAccessEvent], mfaRequired: Bool = false, currentAdminID: UUID, canManage: Bool = true, csrf token: String) -> Response {
        let activeCount = admins.filter { $0.disabledAt == nil && $0.role == "administrator" }.count
        let rows = admins.sorted { $0.email.localizedCaseInsensitiveCompare($1.email) == .orderedAscending }
            .map { admin -> String in
                let isCurrent = admin.id == currentAdminID
                let state = admin.disabledAt.map { "Disabled · \(escape(when($0)))" } ?? "Active"
                let actor = admin.disabledBy.flatMap { id in admins.first(where: { $0.id == id })?.email }
                    .map { " by \(escape($0))" } ?? ""
                let action: String
                if !canManage {
                    action = isCurrent ? "<small>Current account</small>" : ""
                } else if isCurrent {
                    action = "<small>Current account</small>"
                } else {
                    let targetID = admin.id!.uuidString
                    let roleChange: String
                    if admin.disabledAt == nil && admin.role == "administrator" && activeCount <= 1 {
                        roleChange = "<small>Last active administrator</small>"
                    } else {
                        let newRole = admin.role == "administrator" ? "viewer" : "administrator"
                        let label = newRole == "viewer" ? "Make viewer" : "Make administrator"
                        roleChange = "<form method=\"post\" action=\"/administrators/\(targetID)/role\">\(csrf(token))<input type=\"hidden\" name=\"role\" value=\"\(newRole)\"><button class=\"quiet\">\(label)</button></form>"
                    }
                    let enabledChange = admin.disabledAt != nil
                        ? "<form method=\"post\" action=\"/administrators/\(targetID)/enable\">\(csrf(token))<button class=\"quiet\">Enable</button></form>"
                        : "<form method=\"post\" action=\"/administrators/\(targetID)/disable\">\(csrf(token))<button class=\"quiet\">Disable</button></form>"
                    action = roleChange + enabledChange
                }
                let role = admin.role == "administrator" ? "Administrator · full access" : "Viewer · read-only"
                return "<li><div><strong>\(escape(admin.email))</strong><small>\(role) · \(state)\(actor)</small></div>\(action)</li>"
            }.joined()
        let invitationRows = invites.map { invite -> String in
            let status = invite.consumedAt != nil ? "Accepted" : invite.revokedAt != nil ? "Revoked" : invite.expiresAt <= Date() ? "Expired" : "Open"
            let revoke = invite.isActive
                ? "<form method=\"post\" action=\"/administrators/invites/\(invite.id.uuidString)/revoke\">\(csrf(token))<button class=\"quiet\">Revoke</button></form>"
                : ""
            return "<li><div><strong>\(escape(invite.email)) · \(invite.role == "viewer" ? "Viewer" : "Administrator") · \(status)</strong><small>Created by \(escape(invite.createdByEmail)) · \(escape(when(invite.createdAt))) · Expires \(escape(when(invite.expiresAt)))</small></div>\(canManage ? revoke : "")</li>"
        }.joined()
        let accessRows: String = accessEvents.map { event -> String in
            let description: String
            switch event.action {
            case "disabled": description = "disabled \(escape(event.targetEmail))"
            case "enabled": description = "re-enabled \(escape(event.targetEmail))"
            case "role_changed": description = "changed role from \(escape(event.oldRole ?? "unknown")) to \(escape(event.newRole ?? "unknown")) for \(escape(event.targetEmail))"
            case "mfa_enabled": description = "enabled MFA"
            case "mfa_disabled": description = "disabled MFA"
            case "recovery_code_used": description = "used a recovery code"
            case "mfa_policy_required": description = "required MFA for all administrators"
            case "mfa_policy_optional": description = "made administrator MFA optional"
            default: description = "made an account security change"
            }
            return "<li><div><strong>" + escape(event.actorEmail) + " " + description +
                "</strong><small>" + escape(when(event.changedAt)) + "</small></div></li>"
        }.joined()
        let accessHistorySection = canManage ? """
        <section class="card"><h2>Administrator access history</h2>\(accessRows.isEmpty ? "<p class=\"empty\">No access changes recorded.</p>" : "<ul class=\"tokens\">\(accessRows)</ul>")<p class="muted note">Latest 100 events; records expire after 365 days and the server retains at most 10,000. MFA events omit recovery codes and authenticator values.</p></section>
        """ : ""
        let inviteDescription = mfaRequired
            ? "Administrator MFA is required. Invite as a viewer, have them enable MFA, then promote them to administrator."
            : "Administrators can manage devices, policy, and accounts. Viewers can inspect fleet status and history but cannot change server or device state."
        let inviteOptions = mfaRequired
            ? "<option value=\"viewer\" selected>Viewer · read-only</option>"
            : "<option value=\"viewer\">Viewer · read-only</option><option value=\"administrator\">Administrator · full access</option>"
        let inviteSection: String = canManage ? """
        <section class="card"><h2>Invite a teammate</h2><p>\(inviteDescription) MacState does not send email: share the one-time token privately. It expires after 24 hours.</p><form method="post" action="/administrators/invites">\(csrf(token))<label>Teammate email<input type="email" name="email" maxlength="254" autocomplete="email" required></label><label>Access role<select name="role">\(inviteOptions)</select></label><button>Create one-time invite</button></form></section>
        """ : ""
        let mfaPolicySection: String = canManage ? """
        <section class="card"><h2>Administrator MFA policy</h2>
        <p>\(mfaRequired ? "MFA is required for every active administrator." : "MFA is optional for administrators.")</p>
        \(mfaRequired ? "<p class=\"muted note\">To add an administrator, invite them as a viewer, have them enable MFA under Account, then promote them here. Turn off this requirement before any administrator disables MFA.</p><form method=\"post\" action=\"/administrators/mfa-policy\">\(csrf(token))<input type=\"hidden\" name=\"required\" value=\"false\"><button class=\"quiet\">Make MFA optional</button></form>" : "<p class=\"muted note\">Before enabling, every active administrator must have MFA enabled and no active administrator invite can remain. Invite new teammates as viewers first; they can enable MFA before promotion.</p><form method=\"post\" action=\"/administrators/mfa-policy\">\(csrf(token))<input type=\"hidden\" name=\"required\" value=\"true\"><button>Require MFA</button></form>")
        </section>
        """ : ""
        return page("Administrators", """
        <div class="heading"><div><a href="/">All devices</a><h1>Administrators</h1><p class="muted">Invite teammates to manage this MacState server.</p></div></div>
        \(mfaPolicySection)
        \(inviteSection)
        <section class="card"><h2>Accounts</h2><ul class="tokens">\(rows)</ul><p class="muted note">Viewers have read-only fleet access and can change their own password. Administrators can change another account’s role or disable and re-enable it; at least one active administrator must remain. \(mfaRequired ? "Administrators must keep MFA enabled while the server requirement is active." : "Administrators can opt into MFA under Account.")</p></section>
        <section class="card"><h2>Recent invitations</h2>\(invitationRows.isEmpty ? "<p class=\"empty\">No administrator invitations.</p>" : "<ul class=\"tokens\">\(invitationRows)</ul>")<p class="muted note">Latest 100 invitations. Terminal invitations expire from history after 365 days. Raw tokens are never stored or shown again after creation.</p></section>
        \(accessHistorySection)
        """, csrf: token)
    }
    static func administratorInvite(email: String, token inviteToken: String, expires: Date, origin: String) -> Response {
        page("Administrator invite", """
        <section class="card narrow"><p class="eyebrow">One-time invite created</p><h1>Share this invite securely</h1><p>Send the recipient the server address and token through a private channel. The token is shown only now and expires \(escape(when(expires))). Do not put it in a URL or public message.</p><label>Server address<code>\(escape(origin))/invite</code></label><label>One-time token<code class="secret">\(escape(inviteToken))</code></label><p>Invite for \(escape(email)). The recipient will set their own password.</p><a class="button" href="/administrators">Back to administrators</a></section>
        """)
    }
    static func acceptAdministratorInvite(csrf token: String, error: String? = nil, status: HTTPResponseStatus = .ok) -> Response {
        page("Accept administrator invite", """
        <section class="card narrow"><p class="eyebrow">Administrator access</p><h1>Accept an invite</h1><p>Paste the one-time token shared by your MacState administrator, then set your own password.</p>\(error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")<form method="post" action="/invite">\(csrf(token))<label>One-time token<input name="token" autocomplete="off" autocapitalize="off" spellcheck="false" required maxlength="64"></label><label>Password<input name="password" type="password" autocomplete="new-password" required maxlength="72"></label><label>Confirm password<input name="confirmPassword" type="password" autocomplete="new-password" required maxlength="72"></label><button>Accept invite</button></form></section>
        """, status: status)
    }
    static func report(_ device: Device) -> FleetReport? {
        guard let data = device.latestReport?.data(using: .utf8) else { return nil }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(FleetReport.self, from: data)
    }
    static func state(_ device: Device, policy: any PostureRequirementSet = PosturePolicy(requireFileVault: false, requireFirewall: false),
                      now: Date = Date()) -> (String, String) {
        if device.revokedAt != nil { return ("Revoked", "muted") }
        guard let seen = device.lastSeen else { return ("Awaiting first check-in", "muted") }
        if now.timeIntervalSince(seen) > Double(policy.freshnessSeconds) { return ("No recent contact", "warning") }
        guard let observed = device.observedAt, now.timeIntervalSince(observed) <= Double(policy.freshnessSeconds) else { return ("Stale observation", "warning") }
        guard let report = report(device) else { return ("Unknown", "muted") }
        if report.error != nil { return ("Inspection failed", "error") }
        if report.observation?.compliant == false { return ("Drift detected", "warning") }
        guard report.observation != nil else { return ("Unknown", "warning") }
        if report.clockAheadSeconds != nil { return ("Clock mismatch", "warning") }
        return ("Compliant", "success")
    }
    static func postureLabel(_ state: PostureState) -> String {
        switch state {
        case .enabled: return "Enabled"
        case .disabled: return "Disabled"
        case .inProgress: return "In progress"
        case .unknown: return "Unknown"
        }
    }
    static func postureSummary(_ device: Device) -> String {
        guard let report = report(device) else { return "No posture report yet · MacState agent version unknown" }
        let agent = AgentVersion.validated(report.agentVersion).map(escape) ?? "unknown"
        guard let posture = report.posture else { return "No posture report yet · MacState agent \(agent)" }
        return "macOS \(escape(posture.macOSVersion)) · MacState agent \(agent) · FileVault \(postureLabel(posture.fileVault)) · Firewall \(postureLabel(posture.firewall))"
    }
    static func postureProbeDetails(_ posture: MacPosture) -> String? {
        guard let diagnostics = posture.probeDiagnostics else { return nil }
        let probes = [("Hardware model", diagnostics.hardwareModel), ("FileVault", diagnostics.fileVault),
                      ("Firewall", diagnostics.firewall)]
        let failures = probes.compactMap { name, status -> String? in
            guard let failure = probeFailure(status) else { return nil }
            return "\(name): \(failure.label)"
        }
        guard !failures.isEmpty else { return nil }
        return "<p class=\"muted\">Probe details: \(failures.map(escape).joined(separator: " · "))</p>"
    }
    private static func probeFailure(_ status: MacPostureProbeStatus) -> (label: String, guidance: String)? {
        switch status {
        case .reported: return nil
        case .commandFailed:
            return ("command failed", "The fixed query did not complete successfully. Confirm the macOS status command is available, then request another check-in.")
        case .timedOut:
            return ("timed out (15-second limit)", "The fixed query exceeded 15 seconds. Check this Mac’s current load, then request another check-in.")
        case .outputTooLarge:
            return ("output exceeded 1 KiB limit", "The query output exceeded the agent’s limit. Check the MacState agent version and macOS compatibility.")
        case .unrecognized:
            return ("unrecognized output", "The query returned a value the agent cannot interpret. Check for a macOS format change and update the agent if needed.")
        }
    }
    static func postureCompliance(_ device: Device, policy: any PostureRequirementSet, now: Date = Date()) -> (String, String) {
        guard policy.requireFileVault || policy.requireFirewall || policy.minimumMacOSVersion != nil || policy.minimumAgentVersion != nil else { return ("No requirements", "muted") }
        if device.revokedAt != nil { return ("Revoked", "muted") }
        guard let lastSeen = device.lastSeen, now.timeIntervalSince(lastSeen) <= Double(policy.freshnessSeconds) else { return ("No recent contact", "warning") }
        guard let observed = device.observedAt, now.timeIntervalSince(observed) <= Double(policy.freshnessSeconds) else { return ("Stale observation", "warning") }
        guard let snapshot = report(device) else { return ("Unknown", "warning") }
        if snapshot.clockAheadSeconds != nil { return ("Clock mismatch", "warning") }
        let agentMeets = policy.minimumAgentVersion.flatMap { AgentVersion.meetsMinimum(snapshot.agentVersion, minimum: $0) }
        if agentMeets == false { return ("Needs attention", "warning") }
        if policy.minimumAgentVersion != nil && agentMeets == nil { return ("Unknown", "warning") }
        guard let posture = snapshot.posture else { return ("Unknown", "warning") }
        let requirements = [(policy.requireFileVault, posture.fileVault), (policy.requireFirewall, posture.firewall)]
        let versionMeets = policy.minimumMacOSVersion.flatMap { MacOSVersion.meets(posture.macOSVersion, minimum: $0) }
        if requirements.contains(where: { $0.0 && $0.1 == .disabled }) { return ("Needs attention", "warning") }
        if versionMeets == false { return ("Needs attention", "warning") }
        if requirements.contains(where: { $0.0 && $0.1 != .enabled }) { return ("Unknown", "warning") }
        if policy.minimumMacOSVersion != nil && versionMeets == nil { return ("Unknown", "warning") }
        return ("Compliant", "success")
    }
    enum IssueCategory: String, CaseIterable {
        case connection, file, security, clock
        var label: String {
            switch self {
            case .connection: return "Connection and freshness"
            case .file: return "Managed file"
            case .security: return "Security posture"
            case .clock: return "Clock"
            }
        }
    }
    struct DeviceIssue {
        let category: IssueCategory
        let code: String
        let message: String
        let guidance: String
    }
    static func activeAlerts(_ device: Device, policy: any PostureRequirementSet, now: Date = Date()) -> [String] {
        activeIssues(device, policy: policy, now: now).map(\.message)
    }
    static func activeIssues(_ device: Device, policy: any PostureRequirementSet, now: Date = Date()) -> [DeviceIssue] {
        func issue(_ category: IssueCategory, _ code: String, _ message: String, _ guidance: String) -> DeviceIssue {
            DeviceIssue(category: category, code: code, message: message, guidance: guidance)
        }
        guard device.revokedAt == nil else { return [] }
        guard let seen = device.lastSeen else {
            return [issue(.connection, "no_checkin", "No check-in yet", "Check that the Mac is enrolled and its fleet connection is running.")]
        }
        guard now.timeIntervalSince(seen) <= Double(policy.freshnessSeconds) else {
            return [issue(.connection, "offline", "No recent check-in", "Check the Mac’s network connection and fleet connection. Last reported details may be out of date.")]
        }
        guard let observed = device.observedAt, now.timeIntervalSince(observed) <= Double(policy.freshnessSeconds) else {
            return [issue(.connection, "stale", "Device report is stale", "Check the Mac’s date and time and its fleet connection; wait for a fresh observation.")]
        }
        guard let snapshot = report(device) else {
            return [issue(.connection, "unavailable", "Device report is unavailable", "Check the MacState fleet connection and request a fresh check-in.")]
        }
        var issues = [DeviceIssue]()
        if let seconds = snapshot.clockAheadSeconds {
            issues.append(issue(.clock, "clock_ahead", "Device clock appears at least \(seconds) seconds ahead of server", "Check the Mac’s date and time, then wait for a fresh check-in."))
        }
        if snapshot.error != nil {
            issues.append(issue(.file, "file_inspection_failed", "Managed-file inspection failed", "Check the local MacState service and its status on the Mac. Posture information can still be current."))
        } else if snapshot.observation?.compliant == false {
            issues.append(issue(.file, "file_drift", "Managed file needs repair", "Inspect the local MacState service and its recent repair events on the Mac."))
        } else if snapshot.observation == nil {
            issues.append(issue(.file, "file_unknown", "Managed-file state is unknown", "Check the local MacState service and wait for a fresh observation."))
        }
        if let minimum = policy.minimumAgentVersion {
            switch AgentVersion.meetsMinimum(snapshot.agentVersion, minimum: minimum) {
            case .some(true): break
            case .some(false):
                issues.append(issue(.security, "agent_below_minimum", "MacState agent is below required version \(minimum)", "Update MacState on this Mac, then wait for a fresh check-in. The server cannot install the update remotely."))
            case .none:
                issues.append(issue(.security, "agent_version_unknown", "MacState agent version is unavailable or unsupported", "Update MacState to a stable supported version and wait for a fresh check-in."))
            }
        }
        guard let posture = snapshot.posture else {
            issues.append(issue(.security, "posture_unavailable", "Security and hardware inventory is unavailable", "Check that the Mac is running a fleet agent that reports posture, then wait for a fresh check-in."))
            return issues
        }
        if MacOSVersion.components(posture.macOSVersion) == nil {
            issues.append(issue(.security, "macos_unknown", "macOS version is unknown", "Check the MacState agent version and whether it can report the installed macOS version."))
        } else if let minimum = policy.minimumMacOSVersion,
                  MacOSVersion.meets(posture.macOSVersion, minimum: minimum) == false {
            issues.append(issue(.security, "macos_below_minimum", "macOS is below the required version \(minimum)", "Review the required macOS version and plan an update for this Mac."))
        }
        let diagnostics = posture.probeDiagnostics
        let model = posture.hardwareModel.trimmingCharacters(in: .whitespacesAndNewlines)
        if model.isEmpty || model.caseInsensitiveCompare("unknown") == .orderedSame {
            let failure: (label: String, guidance: String)?
            if let diagnostic = diagnostics?.hardwareModel { failure = probeFailure(diagnostic) }
            else { failure = nil }
            let detail = failure.map { " (\($0.label))" } ?? ""
            let guidance = failure?.guidance ?? "Check whether the MacState agent can report this Mac’s hardware model, then wait for a fresh check-in."
            issues.append(issue(.security, "hardware_model_unknown", "Hardware model is unknown\(detail)", guidance))
        }
        for (required, label, status, probeStatus) in [(policy.requireFileVault, "FileVault", posture.fileVault, diagnostics?.fileVault),
                                                       (policy.requireFirewall, "Firewall", posture.firewall, diagnostics?.firewall)] {
            guard required else { continue }
            switch status {
            case .enabled: break
            case .disabled: issues.append(issue(.security, "\(label.lowercased())_disabled", "\(label) is disabled", "Review \(label) settings on the Mac and your organization’s requirements."))
            case .inProgress: issues.append(issue(.security, "\(label.lowercased())_in_progress", "\(label) change is in progress", "Allow the \(label) change to finish, then check again."))
            case .unknown:
                let failure = probeStatus.flatMap(probeFailure)
                let message = "\(label) status is unknown" + (failure.map { " (\($0.label))" } ?? "")
                let guidance = failure?.guidance ?? "Check whether the Mac can report its \(label.lowercased()) status, then wait for a fresh check-in."
                issues.append(issue(.security, "\(label.lowercased())_unknown", message, guidance))
            }
        }
        return issues
    }
    static func when(_ date: Date?) -> String {
        guard let date else { return "Not yet" }
        return date.formatted(date: .abbreviated, time: .standard)
    }
    static func dashboard(devices: [Device], enrollments: [Enrollment], csrf token: String, canManage: Bool = true,
                          policy: PosturePolicy = PosturePolicy(requireFileVault: false, requireFirewall: false),
                          policyGroups: [UUID: PosturePolicyGroup] = [:],
                          page: Int = 1, pageCount: Int = 1, totalDevices: Int? = nil,
                          fleetAlertCount: Int? = nil, search: String = "") -> Response {
        let now = Date()
        func effectivePolicy(_ device: Device) -> any PostureRequirementSet {
            guard let id = device.policyGroupID, let group = policyGroups[id] else { return policy }
            return group
        }
        let rows = devices.map { device -> String in
            let devicePolicy = effectivePolicy(device)
            let status = state(device, policy: devicePolicy, now: now)
            let postureStatus = postureCompliance(device, policy: devicePolicy, now: now)
            let id = device.id!.uuidString
            let scope = device.policyGroupID.flatMap { policyGroups[$0]?.name } ?? "Fleet default"
            let selection = canManage
                ? "<input class=\"device-select\" type=\"checkbox\" name=\"deviceIDs\" value=\"\(id)\" form=\"bulk-policy-group\" aria-label=\"Select \(escape(device.name))\">"
                : ""
            return "<tr><td>\(selection)<a class=\"device\" href=\"/devices/\(id)\">\(escape(device.name))</a></td><td><span class=\"badge \(status.1)\">\(status.0)</span></td><td><span class=\"badge \(postureStatus.1)\">\(postureStatus.0)</span><small>\(escape(scope)) · \(postureSummary(device))</small></td><td>Managed file <small>Revision 1</small></td><td>\(escape(when(device.lastSeen)))</td></tr>"
        }.joined()
        let reports = devices.compactMap { report($0)?.posture }
        let fileVaultOff = reports.filter { $0.fileVault == .disabled }.count
        let firewallOff = reports.filter { $0.firewall == .disabled }.count
        let incompletePosture = devices.count - reports.filter {
            $0.fileVault != .unknown && $0.firewall != .unknown &&
            !$0.hardwareModel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
            $0.hardwareModel.caseInsensitiveCompare("unknown") != .orderedSame &&
            MacOSVersion.components($0.macOSVersion) != nil
        }.count
        let alertRows = devices.compactMap { device -> String? in
            let alerts = activeAlerts(device, policy: effectivePolicy(device), now: now)
            guard !alerts.isEmpty, let id = device.id else { return nil }
            return "<li><div><a class=\"device\" href=\"/devices/\(id.uuidString)\">\(escape(device.name))</a><small>\(escape(alerts.joined(separator: " · ")))</small></div><span class=\"badge warning\">Needs attention</span></li>"
        }.joined()
        func pageURL(_ page: Int) -> String {
            var components = URLComponents(); components.path = "/"
            components.queryItems = [URLQueryItem(name: "page", value: String(page))]
            if !search.isEmpty { components.queryItems?.append(URLQueryItem(name: "q", value: search)) }
            return escape(components.string ?? "/")
        }
        let previous = page > 1 ? "<a href=\"\(pageURL(page - 1))\">Previous</a>" : ""
        let next = page < pageCount ? "<a href=\"\(pageURL(page + 1))\">Next</a>" : ""
        let navigation = "<nav aria-label=\"Device pages\">\(previous)<span>Page \(page) of \(pageCount)</span>\(next)</nav>"
        let pending = enrollments.map { item -> String in
            let available = item.consumedAt == nil && item.expiresAt > Date()
            let revoke = available && canManage ? "<form method=\"post\" action=\"/enrollments/\(item.id!.uuidString)/revoke\">\(csrf(token))<button class=\"quiet\">Revoke</button></form>" : ""
            return "<li><div><strong>\(escape(item.label))</strong><small>\(available ? "Expires " + escape(when(item.expiresAt)) : "Used, revoked, or expired")</small></div>\(revoke)</li>"
        }.joined()
        let policyEditor = canManage ? """
        <form method="post" action="/posture-policy">\(csrf(token))<label>FileVault <select name="fileVault"><option value="optional" \(policy.requireFileVault ? "" : "selected")>Optional</option><option value="required" \(policy.requireFileVault ? "selected" : "")>Required</option></select></label><label>Firewall <select name="firewall"><option value="optional" \(policy.requireFirewall ? "" : "selected")>Optional</option><option value="required" \(policy.requireFirewall ? "selected" : "")>Required</option></select></label><label>Minimum macOS version <input name="minimumMacOSVersion" value="\(escape(policy.minimumMacOSVersion ?? ""))" placeholder="e.g. 15.4" maxlength="11"><small>Leave blank for no minimum. Use numbers separated by dots.</small></label><label>Minimum MacState agent version <input name="minimumAgentVersion" value="\(escape(policy.minimumAgentVersion ?? ""))" placeholder="e.g. 0.1.0" maxlength="48"><small>Leave blank for no minimum. Stable semantic versions only; older or unrecognized reports alert as unknown.</small></label><label>Report freshness window (seconds) <input name="freshnessSeconds" type="number" min="90" max="86400" step="1" value="\(policy.freshnessSeconds)" required><small>90–86,400 seconds. A longer window delays missing-contact alerts and allows older observations to count as compliant.</small></label><button>Save requirements</button></form>
        """ : "<p class=\"muted\">Read-only view. Contact an administrator to change fleet requirements.</p>"
        let enrollmentPanel = canManage ? """
        <section class="columns" id="enroll"><div class="card"><p class="eyebrow">One-time enrollment</p><h2>Connect your next Mac.</h2><p class="muted">Create a token, then paste it into the MacState app. Tokens expire after 30 minutes and can be used once.</p><form method="post" action="/enrollments">\(csrf(token))<label>Enrollment label<input name="label" placeholder="Steve’s development Mac" maxlength="80" required></label><button>Create enrollment token</button></form></div><div class="card"><h2>Recent enrollment tokens</h2><ul class="tokens">\(pending.isEmpty ? "<li>No enrollment tokens yet.</li>" : pending)</ul></div></section>
        """ : ""
        let groupOptions = policyGroups.values
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            .map { group in "<option value=\"\(group.id!.uuidString)\">\(escape(group.name))</option>" }
            .joined()
        let bulkGroupAssignment = canManage ? """
        <form id="bulk-policy-group" method="post" action="/devices/policy-group/bulk">\(csrf(token))<label>Assign selected devices on this page<select name="groupID"><option value="">Fleet default</option>\(groupOptions)</select></label><button class="quiet">Apply to selected devices</button><p class="muted note">Select devices in the table. All selected assignments are applied together and recorded in group history.</p></form>
        """ : ""
        return Self.page("Devices", """
        <div class="heading"><div><p class="eyebrow">Device overview</p><h1>Keep approved state in sight.</h1><p class="muted">Enrollment, compliance, and repair activity across your Macs.</p><a href="/inventory.csv">Download fleet inventory (CSV)</a></div>\(canManage ? "<a class=\"button\" href=\"#enroll\">Enroll a Mac</a>" : "")</div>
        <!-- alerts:start --><section class="card"><div class="section-heading"><h2>Active alerts</h2>\(fleetAlertCount.map { "<a href=\"/alerts\">View all \($0) affected devices</a>" } ?? "")</div>\(alertRows.isEmpty ? "<p>No active alerts among the devices shown.</p>" : "<ul class=\"tokens\">\(alertRows)</ul>")<p class="muted note">This list covers the devices on this page. The fleet-wide link includes other pages. Refresh to update; offline devices may have unreported changes.</p></section><!-- alerts:end -->
        <section class="metrics"><div class="card"><span>\(search.isEmpty ? "Enrolled devices" : "Matching devices")</span><strong>\(totalDevices ?? devices.count)</strong></div><div class="card"><span>File policy compliant & recently reported on this page</span><strong>\(devices.filter { state($0, policy: effectivePolicy($0), now: now).0 == "Compliant" }.count)</strong></div><div class="card"><span>File policy needs attention on this page</span><strong>\(devices.filter { !["Compliant", "Revoked"].contains(state($0, policy: effectivePolicy($0), now: now).0) }.count)</strong></div></section>
        <section class="metrics"><div class="card"><span>This page: FileVault off</span><strong>\(fileVaultOff)</strong></div><div class="card"><span>This page: Firewall off</span><strong>\(firewallOff)</strong></div><div class="card"><span>This page: Core inventory missing or unknown</span><strong>\(incompletePosture)</strong></div></section>
        <section class="card"><div class="section-heading"><h2>Devices</h2><a href="\(pageURL(page))">Refresh status</a></div><form method="get" action="/"><label>Search device names<input name="q" value="\(escape(search))" maxlength="80" placeholder="Device name"></label><button>Search</button> \(search.isEmpty ? "" : "<a href=\"/\">Clear search</a>")</form>\(bulkGroupAssignment)<div class="table-wrap"><table><thead><tr><th>Device</th><th>File policy</th><th>Posture policy</th><th>Approved policy</th><th>Last contact</th></tr></thead><tbody>\(rows.isEmpty ? (search.isEmpty ? "<tr><td colspan=\"5\" class=\"empty\">No devices yet. Create an enrollment token below, then connect the MacState app.</td></tr>" : "<tr><td colspan=\"5\" class=\"empty\">No devices match this search.</td></tr>") : rows)</tbody></table></div>\(navigation)<p class="muted note">Posture counters include the latest reports, including offline devices. Compliance requires a recent report.</p></section>
        <section class="card"><div class="section-heading"><h2>Fleet default posture requirements</h2><div><a href="/policy-history">View changes</a> · <a href="/policies">Manage policy groups</a></div></div><p class="muted">These requirements apply to Macs without a group assignment. \(postureScopeDisclosure)</p>\(policyEditor)</section>
        \(enrollmentPanel)
        """, csrf: token)
    }
    static func policyHistory(_ changes: [PolicyChange], canManage: Bool = true, csrf token: String) -> Response {
        func values(_ value: PolicyValues) -> String {
            "FileVault \(value.fileVault ? "required" : "optional") · Firewall \(value.firewall ? "required" : "optional") · Minimum macOS \(escape(value.minimum ?? "none")) · Minimum agent \(escape(value.minimumAgentVersion ?? "none")) · Freshness \(value.freshness) seconds"
        }
        let rows = changes.map { change in
            "<li><div><strong>\(ISO8601DateFormatter().string(from: change.changedAt))</strong><small>Administrator ID \(change.administratorID.uuidString)</small>\(change.restoresSequence.map { "<small>Restored entry #\($0)</small>" } ?? "")<small>Before: \(values(change.before))</small><small>After: \(values(change.after))</small>\(canManage ? "<form method=\"post\" action=\"/policy-history/restore\">\(csrf(token))<input type=\"hidden\" name=\"sequence\" value=\"\(change.sequence)\"><button class=\"quiet\">Restore these requirements</button></form>" : "")</div></li>"
        }.joined()
        return page("Requirement changes", """
        <section class="card"><h1>Requirement changes</h1><p class="muted">Up to 500 changes, newest first. Times are server times in UTC. Changes made before this history was introduced, or outside MacState, are not recorded.</p>\(rows.isEmpty ? "<p>No recorded requirement changes.</p>" : "<ul class=\"tokens\">\(rows)</ul>")<p><a href="/">Back to devices</a></p></section>
        """, csrf: token)
    }
    static func policyGroups(_ groups: [PosturePolicyGroup], assignmentCounts: [UUID: Int],
                             canManage: Bool, csrf token: String) -> Response {
        func editor(_ action: String, name: String, fileVault: Bool, firewall: Bool,
                    minimum: String?, minimumAgent: String?, freshness: Int, button: String) -> String {
            "<form method=\"post\" action=\"\(escape(action))\">\(csrf(token))" +
            "<label>Group name<input name=\"name\" value=\"\(escape(name))\" maxlength=\"60\" required></label>" +
            "<label>FileVault <select name=\"fileVault\"><option value=\"optional\" \(fileVault ? "" : "selected")>Optional</option><option value=\"required\" \(fileVault ? "selected" : "")>Required</option></select></label>" +
            "<label>Firewall <select name=\"firewall\"><option value=\"optional\" \(firewall ? "" : "selected")>Optional</option><option value=\"required\" \(firewall ? "selected" : "")>Required</option></select></label>" +
            "<label>Minimum macOS version <input name=\"minimumMacOSVersion\" value=\"\(escape(minimum ?? ""))\" placeholder=\"e.g. 15.4\" maxlength=\"11\"></label>" +
            "<label>Minimum MacState agent version <input name=\"minimumAgentVersion\" value=\"\(escape(minimumAgent ?? ""))\" placeholder=\"e.g. 0.1.0\" maxlength=\"48\"><small>Stable versions only; unknown or prerelease versions do not satisfy this minimum.</small></label>" +
            "<label>Freshness window (seconds) <input name=\"freshnessSeconds\" type=\"number\" min=\"90\" max=\"86400\" value=\"\(freshness)\" required></label>" +
            "<button>\(button)</button></form>"
        }
        let create = canManage
                ? "<section class=\"card\"><h2>Create policy group</h2><p class=\"muted\">Groups set reporting requirements.</p>" +
                editor("/policy-groups", name: "", fileVault: false, firewall: false, minimum: nil,
                       minimumAgent: nil, freshness: 90, button: "Create group") + "</section>"
            : ""
        let rows = groups.map { group -> String in
            let id = group.id!.uuidString
            let count = assignmentCounts[group.id!] ?? 0
            let delete = canManage && count == 0
                ? "<form method=\"post\" action=\"/policy-groups/\(id)/delete\">\(csrf(token))<button class=\"quiet\">Delete unused group</button></form>"
                : "<small>Assigned to \(count) device(s); unassign before deleting.</small>"
            let body = canManage
                ? editor("/policy-groups/\(id)", name: group.name, fileVault: group.requireFileVault,
                         firewall: group.requireFirewall, minimum: group.minimumMacOSVersion,
                         minimumAgent: group.minimumAgentVersion,
                         freshness: group.freshnessSeconds, button: "Save group")
                : "<p>FileVault \(group.requireFileVault ? "required" : "optional") · Firewall \(group.requireFirewall ? "required" : "optional") · Minimum macOS \(escape(group.minimumMacOSVersion ?? "none")) · Minimum agent \(escape(group.minimumAgentVersion ?? "none")) · Freshness \(group.freshnessSeconds) seconds</p>"
            return "<section class=\"card\"><div class=\"section-heading\"><h2>\(escape(group.name))</h2><span class=\"badge\">\(count) device(s)</span></div>\(body)\(delete)</section>"
        }.joined()
        return page("Policy groups", """
        <div class="heading"><div><a href="/">All devices</a><h1>Posture policy groups</h1><p class="muted">Assign different requirements to device cohorts. Unassigned Macs use the fleet default. \(postureScopeDisclosure)</p></div><a href="/policy-group-history">View group history</a></div>
        \(create)
        \(rows.isEmpty ? "<section class=\"card\"><p class=\"empty\">No policy groups yet.</p></section>" : rows)
        """, csrf: token)
    }
    static func policyGroupHistory(_ changes: [PolicyGroupChange], csrf token: String) -> Response {
        func snapshot(_ value: PolicyGroupSnapshot?) -> String {
            guard let value else { return "Unassigned" }
            return "\(escape(value.name)) · FileVault \(value.fileVault ? "required" : "optional") · Firewall \(value.firewall ? "required" : "optional") · minimum macOS \(escape(value.minimumMacOSVersion ?? "none")) · minimum agent \(escape(value.minimumAgentVersion ?? "none")) · freshness \(value.freshnessSeconds)s"
        }
        let rows = changes.map { change in
            let target = change.deviceName.map { " for device \(escape($0))" } ?? ""
            return "<li><div><strong>\(escape(change.action.capitalized)) · \(escape(change.groupName))\(target)</strong>" +
                "<small>\(escape(when(change.changedAt))) · administrator \(change.administratorID.uuidString)</small>" +
                "<small>Before: \(snapshot(change.before))</small><small>After: \(snapshot(change.after))</small></div></li>"
        }.joined()
        return page("Policy group history", """
        <section class="card"><div class="heading"><div><a href="/policies">Policy groups</a><h1>Policy group history</h1><p class="muted">Latest 500 group changes and device assignments, newest first. Times use the server clock.</p></div></div>
        \(rows.isEmpty ? "<p class=\"empty\">No policy group changes recorded.</p>" : "<ul class=\"tokens\">\(rows)</ul>")</section>
        """, csrf: token)
    }
    static func alerts(_ entries: [FleetAlert], total: Int, pageNumber: Int, pageCount: Int,
                       category: IssueCategory? = nil, csrf token: String,
                       deliveryStatus: AlertWebhookStatus? = nil, canManage: Bool = true) -> Response {
        let rows: String = entries.map { entry -> String in
            let guidance = entry.guidance.isEmpty ? "" : "<small>Suggested checks: \(escape(entry.guidance.joined(separator: " · ")))</small>"
            return "<li><div><a class=\"device\" href=\"/devices/\(entry.deviceID.uuidString)\">\(escape(entry.deviceName))</a><small>\(escape(entry.reasons.joined(separator: " · ")))</small>\(guidance)</div><span class=\"badge warning\">Needs attention</span></li>"
        }.joined()
        func pageURL(_ page: Int) -> String {
            "/alerts?page=\(page)" + (category.map { "&amp;category=\($0.rawValue)" } ?? "")
        }
        let options: String = IssueCategory.allCases.map { item -> String in
            "<option value=\"\(item.rawValue)\" \(category == item ? "selected" : "")>\(item.label)</option>"
        }.joined()
        let previous = pageNumber > 1 ? "<a href=\"\(pageURL(pageNumber - 1))\">Previous</a>" : ""
        let next = pageNumber < pageCount ? "<a href=\"\(pageURL(pageNumber + 1))\">Next</a>" : ""
        let delivery: String
        if let status = deliveryStatus, status.enabled {
            let last = status.lastDeliveredAt.map { "Last delivered \(escape(when($0)))." } ?? "No webhook event delivered yet."
            let failure = status.lastAttemptFailed
                ? " Latest delivery issue: \(escape(AlertDeliveryFailure.message(for: status.lastAttemptError))). The event will retry."
                : ""
            let testForm = canManage ? "<form method=\"post\" action=\"/alerts/webhook/test\">\(csrf(token))<button class=\"quiet\">Send test event</button></form>" : ""
            delivery = "<p class=\"muted note\">Server webhook is enabled. \(status.pending) event(s) pending. \(last)\(failure)</p>\(testForm)"
        } else {
            delivery = "<p class=\"muted note\">Server webhook delivery is not configured.</p>"
        }
        return page("Fleet alerts", """
        <div class="heading"><div><a href="/">All devices</a><h1>Fleet alerts</h1><p class="muted">\(total) affected devices \(category == nil ? "across the fleet" : "in this category").</p></div><div><a href="/alerts/history">Delivery history</a> · <a href="\(pageURL(pageNumber))">Refresh</a></div></div>
        <section class="card"><h2>Server notifications</h2><p>When fleet alerts change, MacState can send a signed webhook event to your configured HTTPS endpoint. The payload includes the affected-device count and dashboard link, but no device names or credentials. Event IDs are stable across retries.</p>\(delivery)</section>
        <section class="card"><h2>Desktop notifications</h2><p class="muted">Optional: while this page stays open, check all fleet alerts about once a minute and notify you when they change. The notification contains a count, not device names. Browser permission is required; closing or reloading this page stops monitoring.</p><button id="alert-monitor-toggle" type="button" disabled>Enable notifications</button><p id="alert-monitor-status" role="status" aria-live="polite">Desktop notifications require JavaScript.</p></section>
        <section class="card"><form method="get" action="/alerts"><label>Alert category<select name="category"><option value="" \(category == nil ? "selected" : "")>All categories</option>\(options)</select></label><button>Filter alerts</button></form>\(rows.isEmpty ? "<p>No active alerts in this view.</p>" : "<ul class=\"tokens\">\(rows)</ul>")<nav aria-label="Alert pages">\(previous)<span>Page \(pageNumber) of \(pageCount)</span>\(next)</nav><p class="muted note">Computed from the latest reports and current policy. Offline or stale devices show connection alerts until a fresh report arrives; they may have unreported changes. Results can change while browsing.</p></section>
        """, csrf: token, alertMonitor: true)
    }
    static func alertNotificationHistory(_ entries: [AlertNotificationHistoryEntry]) -> Response {
        let rows = entries.map { entry -> String in
            let result: String
            if let deliveredAt = entry.deliveredAt {
                result = "Delivered at \(escape(when(deliveredAt)))"
            } else if entry.lastAttemptFailed {
                result = "Retrying: \(escape(AlertDeliveryFailure.message(for: entry.lastAttemptError)))"
            } else {
                result = entry.attemptCount == 0 ? "Queued" : "Delivery in progress"
            }
            let summary = entry.isTest ? "Webhook test event" : entry.affectedCount == 0 ? "No alerts remain" : "\(entry.affectedCount) affected device(s)"
            return "<li><div><strong>\(summary)</strong><small>\(result) · \(entry.attemptCount) attempt(s) · Created \(escape(when(entry.createdAt)))</small></div><code>\(escape(entry.eventID.uuidString.lowercased()))</code></li>"
        }.joined()
        return page("Alert delivery history", """
        <div class="heading"><div><a href="/alerts">Fleet alerts</a><h1>Alert delivery history</h1><p class="muted">Latest 100 server webhook events. A new alert change can replace an older event that has not yet been sent.</p></div></div>
        <section class="card">\(rows.isEmpty ? "<p class=\"empty\">No server webhook events have been recorded.</p>" : "<ul class=\"tokens\">\(rows)</ul>")<p class="muted note">Event IDs let webhook receivers deduplicate retries. The payload excludes device names and credentials. Delivered entries are retained for 30 days.</p></section>
        """)
    }
    static func enrollment(token: String, label: String, expires: Date, origin: String, csrf csrfToken: String) -> Response {
        page("Enrollment token", """
        <section class="card narrow"><p class="eyebrow">Ready to enroll</p><h1>Connect \(escape(label)).</h1><p>In the MacState app, start the local service, then open the Fleet connection section.</p><label>Server URL<code>\(escape(origin))</code></label><label>One-time enrollment token<code class="secret" id="enrollment-token">\(escape(token))</code></label><p class="muted">Shown only now. Expires \(escape(when(expires))). After enrollment, the Mac receives its own revocable device credential.</p><a class="button" href="/">Back to devices</a></section>
        """, csrf: csrfToken)
    }
    static func confirmDeviceDeletion(_ device: Device, csrf token: String) -> Response {
        let id = device.id!.uuidString
        return page("Delete device", """
        <section class="card narrow danger"><h1>Delete \(escape(device.name))?</h1><p>This permanently removes the device record, its latest report and posture history, retained repair history, check-in receipts, and enrollment retry record from this server. This cannot be undone here.</p><p>It does not erase copies in backups or delete the app or files on the Mac. Disconnect the Mac separately to remove its local credential.</p><form method="post" action="/devices/\(id)/delete">\(csrf(token))<input type="hidden" name="confirmation" value="delete"><button class="destructive">Permanently delete device</button> <a href="/devices/\(id)">Cancel</a></form></section>
        """, csrf: token)
    }
    static func metadata(_ observation: FleetObservation?) -> String {
        guard let metadata = observation?.metadata else {
            return observation?.reasons.contains("missing") == true ? "Missing file" : "Unavailable"
        }
        return "\(escape(metadata.mode)) · \(metadata.uid):\(metadata.gid) · \(metadata.size) B · inode \(metadata.inode)"
    }
    static func eventCard(_ event: FleetEvent, receivedAt: Date? = nil, imported: Bool = false) -> String {
        """
        <article class="event"><div class="section-heading"><strong>\(escape(event.outcome.capitalized)) <span class="muted">· \(escape(event.trigger))</span></strong><time>\(escape(when(event.time)))</time></div>\(receivedAt.map { "<small>" + (imported ? "Imported at upgrade " : "Received ") + escape(when($0)) + "</small>" } ?? "")<p>\(escape(event.details.joined(separator: ", ")))</p><details><summary>Before and after</summary><div class="comparison"><div><small>Before</small><code>\(metadata(event.before))</code></div><div><small>After</small><code>\(metadata(event.after))</code></div></div></details>\(event.failure.map { "<p class=\"error\">Failed at \(escape($0.stage)) · Replacement \($0.replacementCommitted ? "already applied" : "not applied")</p>" } ?? "")\(event.afterInspectionError.map { "<p class=\"error\">After inspection: \(escape($0))</p>" } ?? "")</article>
        """
    }
    static func repairHistory(_ device: Device, entries: [StoredRepair], total: Int,
                              pageNumber: Int, pageCount: Int, csrf token: String) -> Response {
        let path = "/devices/\(device.id!.uuidString)/activity"
        let cards = entries.map { entry -> String in
            if let event = entry.event { return eventCard(event, receivedAt: entry.receivedAt, imported: entry.imported) }
            return "<article class=\"event\"><strong>\(escape(entry.outcome.capitalized))</strong><p>Agent time: \(escape(when(entry.eventTime))) · \(entry.imported ? "Imported at upgrade" : "Received"): \(escape(when(entry.receivedAt)))</p><p>Details were unavailable or exceeded the storage limit.</p></article>"
        }.joined()
        let previous = pageNumber > 1 ? "<a href=\"\(path)?page=\(pageNumber - 1)\">Previous</a>" : ""
        let next = pageNumber < pageCount ? "<a href=\"\(path)?page=\(pageNumber + 1)\">Next</a>" : ""
        return page("Repair history", """
        <div class="heading"><div><a href="/devices/\(device.id!.uuidString)">Back to device</a><h1>Repair history · \(escape(device.name))</h1><p class="muted">\(total) retained repairs and failures.</p></div></div>
        <section class="card">\(cards.isEmpty ? "<p>No repairs or failures received.</p>" : cards)<nav aria-label="Repair history pages">\(previous)<span>Page \(pageNumber) of \(pageCount)</span>\(next)</nav><p class="muted note">Up to 500 repairs and failures, ordered by when the server recorded them. Imported entries were already in the latest saved snapshot at upgrade; their original receipt time is unknown. Agent event times can differ from server time. Routine unchanged checks are omitted. Only events included in received snapshots are retained, and identical events from older services can merge.</p></section>
        """, csrf: token)
    }
    static func device(_ device: Device, csrf token: String,
                       policy: any PostureRequirementSet = PosturePolicy(requireFileVault: false, requireFirewall: false),
                       policyGroups: [PosturePolicyGroup] = [],
                       checkIns: [Date] = [], nameChanges: [DeviceNameChange] = [], canManage: Bool = true) -> Response {
        let status = state(device, policy: policy)
        let postureStatus = postureCompliance(device, policy: policy)
        let snapshot = report(device)
        let events = (snapshot?.events.reversed().map { eventCard($0) })?.joined() ?? ""
        let posture = snapshot?.posture.map { facts in
            """
            <dl><dt>macOS version</dt><dd>\(escape(facts.macOSVersion))</dd><dt>Hardware model</dt><dd>\(escape(facts.hardwareModel))</dd><dt>FileVault</dt><dd>\(postureLabel(facts.fileVault))</dd><dt>Firewall</dt><dd>\(postureLabel(facts.firewall))</dd></dl>
            \(postureProbeDetails(facts) ?? "")
            """
        } ?? "<p class=\"empty\">Waiting for a check-in from an agent that reports posture.</p>"
        let issues = activeIssues(device, policy: policy)
        let issueRows = issues.map { issue in
            "<li><div><strong>\(escape(issue.message))</strong><small>\(escape(issue.guidance))</small></div></li>"
        }.joined()
        let attention = device.revokedAt == nil
            ? "<section class=\"card\"><h2>What needs attention</h2>\(issueRows.isEmpty ? "<p>No active alerts for this device.</p>" : "<ul class=\"tokens\">\(issueRows)</ul>")<p class=\"muted note\">Based on the latest report and current policy. Refresh to update.</p></section>"
            : ""
        let postureChanges = (snapshot?.postureChanges ?? []).reversed().map { change in
            "<li><strong>\(escape(change.field))</strong>: \(escape(change.previous)) → \(escape(change.current)) <small>\(escape(when(change.observedAt)))</small></li>"
        }.joined()
        let timestamp = ISO8601DateFormatter()
        timestamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let checkInRows: String = checkIns.map { date -> String in
            let value = timestamp.string(from: date)
            return "<li><time datetime=\"\(escape(value))\">\(escape(value))</time></li>"
        }.joined()
        let nameChangeRows = nameChanges.map { change in
            "<li><strong>\(escape(change.previousName)) → \(escape(change.currentName))</strong><small>\(escape(when(change.changedAt))) · \(escape(change.administratorEmail))</small></li>"
        }.joined()
        let nameEditor: String = canManage ? "<section class=\"card\"><h2>Device name</h2><p class=\"muted\">Set a fleet label without changing the Mac’s enrollment or credential.</p><form method=\"post\" action=\"/devices/\(device.id!.uuidString)/name\">\(csrf(token))<label>Display name<input name=\"name\" value=\"\(escape(device.name))\" maxlength=\"80\" required></label><button>Save name</button></form></section>" : ""
        let groupOptions = policyGroups.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            .map { "<option value=\"\($0.id!.uuidString)\" \(device.policyGroupID == $0.id ? "selected" : "")>\(escape($0.name))</option>" }.joined()
        let groupEditor: String = canManage
            ? "<section class=\"card\"><h2>Posture policy assignment</h2><p class=\"muted\">Unassigned devices use the fleet default. Assign a group to apply its freshness and security requirements here.</p><form method=\"post\" action=\"/devices/\(device.id!.uuidString)/policy-group\">\(csrf(token))<label>Policy group<select name=\"groupID\"><option value=\"\" \(device.policyGroupID == nil ? "selected" : "")>Fleet default</option>\(groupOptions)</select></label><button>Save assignment</button></form><p class=\"muted note\"><a href=\"/policies\">Manage policy groups</a></p></section>"
            : ""
        let deviceAccess: String = canManage ? "<section class=\"card danger\"><h2>Device access</h2><p class=\"muted\">Revoking blocks future server access. It does not stop local policy enforcement or delete files from the Mac.</p>\(device.revokedAt == nil ? "<form method=\"post\" action=\"/devices/\(device.id!.uuidString)/revoke\">\(csrf(token))<button class=\"destructive\">Revoke device credential</button></form>" : "<p>Credential revoked \(escape(when(device.revokedAt))). Enroll again to reconnect.</p><a href=\"/devices/\(device.id!.uuidString)/delete\">Delete device record…</a>")</section>" : ""
        return page(device.name, """
        <div class="heading"><div><a href="/">All devices</a><h1>\(escape(device.name))</h1><p class="muted">\(escape(device.platformVersion)) · Enrolled \(escape(when(device.enrolledAt)))</p></div><span class="badge \(status.1)">\(status.0)</span></div>
        \(nameEditor)
        \(groupEditor)
        <section class="card"><h2>Name changes</h2>\(nameChangeRows.isEmpty ? "<p class=\"empty\">No recorded name changes.</p>" : "<ul class=\"tokens\">\(nameChangeRows)</ul>")<p class="muted note">Up to 100 recent changes for this device, including the administrator and server time. Renaming to the current name does not add an entry.</p></section>
        <section class="metrics"><div class="card"><span>Last contact</span><strong class="date">\(escape(when(device.lastSeen)))</strong></div><div class="card"><span>Observation time</span><strong class="date">\(escape(when(device.observedAt)))</strong></div><div class="card"><span>Approved policy</span><strong class="date">Managed file · v1</strong></div></section>
        \(snapshot?.clockAheadSeconds.map { "<section class=\"card\"><h2>Clock mismatch</h2><p>At the last accepted observation, the device clock appeared at least \($0) seconds ahead of the server. Check the Mac’s date and time. Its reported observation time was limited to the server’s receipt time.</p></section>" } ?? "")
        \(attention)
        <!-- checkins:start --><section class="card"><h2>Recent check-ins</h2>\(checkInRows.isEmpty ? "<p class=\"empty\">No check-in receipts available.</p>" : "<ul class=\"tokens\">\(checkInRows)</ul>")<p class="muted note">Up to 25 unique batches, shown by server receipt time in UTC. Retries of the same batch are not separate check-ins; an offline snapshot may have been observed earlier. Receipts older than seven days are removed when this device sends a new batch.</p></section><!-- checkins:end -->
        <section class="card"><h2>Mac posture</h2><p><span class="badge \(postureStatus.1)">\(postureStatus.0)</span></p><p class="muted">MacState agent version: \(AgentVersion.validated(snapshot?.agentVersion).map(escape) ?? "unknown"). Requirements: FileVault \(policy.requireFileVault ? "required" : "optional"); firewall \(policy.requireFirewall ? "required" : "optional"); minimum macOS \(escape(policy.minimumMacOSVersion ?? "none")); minimum agent \(escape(policy.minimumAgentVersion ?? "none")). Freshness window: \(policy.freshnessSeconds) seconds. Based on the latest device report. \(postureScopeDisclosure)</p>\(posture)</section>
        <section class="card"><h2>Posture changes</h2>\(postureChanges.isEmpty ? "<p class=\"empty\">No reported posture changes yet.</p>" : "<ul class=\"tokens\">\(postureChanges)</ul>")<p class="muted note">Latest 100 changes across macOS, hardware, FileVault, firewall, and MacState agent version. Changes are recorded when the server receives a newer device observation. If a report omits posture, the next available posture is compared with the last known values.</p></section>
        <section class="card"><div class="section-heading"><h2>Latest reported events</h2><a href="/devices/\(device.id!.uuidString)/activity">View retained repairs and failures</a></div>\(snapshot?.error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")\(events.isEmpty ? "<p class=\"empty\">No events in the latest snapshot.</p>" : events)<p class="muted note">Latest snapshot, up to 100 events. The local policy service's in-memory history resets on restart.</p></section>
        \(deviceAccess)
        """, csrf: token)
    }
    static let css = """
    :root{color-scheme:light;--ink:#17273c;--muted:#607084;--line:#dfe6ec;--accent:#087d78}*{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}header{background:#11243a;color:white;padding:24px max(5vw,24px);display:flex;justify-content:space-between;align-items:center}a{color:var(--accent);text-decoration:none}header a{color:white}.brand{font-size:24px;font-weight:750;letter-spacing:-.5px}.brand span{font-size:14px;font-weight:400;margin-left:16px;color:#b4c7d8}nav{display:flex;align-items:center;gap:24px}nav form{margin:0}main{max-width:1180px;margin:40px auto;padding:0 24px}h1{font-size:clamp(28px,4vw,42px);line-height:1.15;letter-spacing:-1.2px;margin:10px 0 16px}h2{font-size:21px;margin:0 0 14px}.eyebrow{text-transform:uppercase;letter-spacing:1.8px;font-size:14px;font-weight:700;color:var(--accent)}.muted,small{color:var(--muted)}small{display:block;font-size:14px}.heading{display:flex;justify-content:space-between;align-items:center;gap:24px;margin-bottom:30px}.card{background:white;border:1px solid var(--line);border-radius:14px;padding:26px;margin-bottom:24px}.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}.metrics .card span{display:block;color:var(--muted);font-size:14px}.metrics strong{font-size:34px;display:block;margin-top:8px}.metrics .date{font-size:19px}.columns{display:grid;grid-template-columns:1fr 1fr;gap:24px}.section-heading{display:flex;justify-content:space-between;align-items:center;gap:16px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th{font-size:14px;color:var(--muted);padding:12px;border-bottom:1px solid var(--line)}td{padding:18px 12px;border-bottom:1px solid var(--line);font-size:15px}.device{font-weight:650}.badge{display:inline-block;font-size:14px;border-radius:20px;padding:5px 12px;background:#eef2f5;white-space:nowrap}.success{color:#146b53;background:#e7f5ee}.warning{color:#8b5b08;background:#fff3d9}.error{color:#b03935}.empty{padding:32px;color:var(--muted);text-align:center}.note{font-size:14px;margin-bottom:0}label{display:block;font-size:14px;font-weight:600;margin:18px 0}input{display:block;width:100%;font:inherit;margin-top:7px;border:1px solid #bdcbd6;border-radius:8px;padding:11px 13px;background:white;color:var(--ink)}button,.button{display:inline-block;background:var(--accent);color:white;border:0;border-radius:8px;padding:11px 18px;font:600 15px -apple-system,BlinkMacSystemFont,sans-serif;cursor:pointer}button.quiet{color:var(--accent);background:#eaf5f4}header button.quiet{background:#223c55;color:white}.login{max-width:460px;margin:60px auto;padding:36px}.narrow{max-width:760px;margin:40px auto}.tokens{list-style:none;padding:0}.tokens li{display:flex;justify-content:space-between;align-items:center;padding:14px 0;border-bottom:1px solid var(--line);gap:12px}.tokens form{margin:0}code{display:block;font:14px/1.7 ui-monospace,SFMono-Regular,monospace;overflow-wrap:anywhere}.secret{background:#eff7f6;border:1px solid #b6ded9;border-radius:8px;padding:16px;font-size:16px;user-select:all}.event{border-top:1px solid var(--line);padding:20px 0}.event time{font-size:14px;color:var(--muted)}.comparison{display:grid;grid-template-columns:1fr 1fr;gap:20px;padding:16px 0}summary{color:var(--accent);font-size:14px;cursor:pointer}.danger{border-left:3px solid #b03935}.destructive{background:#a93c38}footer{max-width:1180px;margin:24px auto 40px;padding:0 24px;font-size:14px;color:var(--muted)}a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid #40b8ac;outline-offset:3px}@media(max-width:750px){.metrics,.columns,.comparison{grid-template-columns:1fr}.heading{align-items:flex-start;flex-direction:column}header{padding:20px}.brand span{display:none}.event .section-heading{align-items:flex-start;flex-direction:column}main{margin-top:26px;padding:0 16px}}
    input.device-select{display:inline-block;width:auto;margin:0 8px 0 0;padding:0}
    """
}
