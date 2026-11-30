import Vapor
import MacStateProtocol

func escape(_ value: String) -> String {
    value.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
        .replacingOccurrences(of: "'", with: "&#39;")
}
enum Pages {
    static func csrf(_ token: String) -> String { "<input type=\"hidden\" name=\"csrf\" value=\"\(escape(token))\">" }
    static func page(_ title: String, _ content: String, csrf token: String? = nil, status: HTTPResponseStatus = .ok) -> Response {
        let nav = token.map { "<a href=\"/\">Devices</a><form method=\"post\" action=\"/logout\">\(csrf($0))<button class=\"quiet\">Sign out</button></form>" } ?? ""
        let html = """
        <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>\(escape(title)) · MacState</title><link rel="stylesheet" href="/style.css"></head><body>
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
    static func report(_ device: Device) -> FleetReport? {
        guard let data = device.latestReport?.data(using: .utf8) else { return nil }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(FleetReport.self, from: data)
    }
    static func state(_ device: Device) -> (String, String) {
        if device.revokedAt != nil { return ("Revoked", "muted") }
        guard let seen = device.lastSeen else { return ("Awaiting first check-in", "muted") }
        if Date().timeIntervalSince(seen) > 90 { return ("Offline", "warning") }
        guard let observed = device.observedAt, Date().timeIntervalSince(observed) <= 90 else { return ("Stale observation", "warning") }
        guard let report = report(device) else { return ("Unknown", "muted") }
        if report.error != nil { return ("Inspection failed", "error") }
        return report.observation?.compliant == true ? ("Compliant", "success") : ("Drift detected", "warning")
    }
    static func when(_ date: Date?) -> String {
        guard let date else { return "Not yet" }
        return date.formatted(date: .abbreviated, time: .standard)
    }
    static func dashboard(devices: [Device], enrollments: [Enrollment], csrf token: String) -> Response {
        let rows = devices.map { device -> String in
            let status = state(device)
            let id = device.id!.uuidString
            return "<tr><td><a class=\"device\" href=\"/devices/\(id)\">\(escape(device.name))</a><small>\(escape(device.platformVersion))</small></td><td><span class=\"badge \(status.1)\">\(status.0)</span></td><td>Managed file <small>Revision 1</small></td><td>\(escape(when(device.lastSeen)))</td></tr>"
        }.joined()
        let pending = enrollments.map { item -> String in
            let available = item.consumedAt == nil && item.expiresAt > Date()
            let revoke = available ? "<form method=\"post\" action=\"/enrollments/\(item.id!.uuidString)/revoke\">\(csrf(token))<button class=\"quiet\">Revoke</button></form>" : ""
            return "<li><div><strong>\(escape(item.label))</strong><small>\(available ? "Expires " + escape(when(item.expiresAt)) : "Used, revoked, or expired")</small></div>\(revoke)</li>"
        }.joined()
        return page("Devices", """
        <div class="heading"><div><p class="eyebrow">Device overview</p><h1>Keep approved state in sight.</h1><p class="muted">Enrollment, compliance, and repair activity across your Macs.</p></div><a class="button" href="#enroll">Enroll a Mac</a></div>
        <section class="metrics"><div class="card"><span>Enrolled devices</span><strong>\(devices.count)</strong></div><div class="card"><span>Compliant & online</span><strong>\(devices.filter { state($0).0 == "Compliant" }.count)</strong></div><div class="card"><span>Needs attention</span><strong>\(devices.filter { !["Compliant", "Revoked"].contains(state($0).0) }.count)</strong></div></section>
        <section class="card"><div class="section-heading"><h2>Devices</h2><a href="/">Refresh status</a></div><div class="table-wrap"><table><thead><tr><th>Device</th><th>Status</th><th>Approved policy</th><th>Last contact</th></tr></thead><tbody>\(rows.isEmpty ? "<tr><td colspan=\"4\" class=\"empty\">No devices yet. Create an enrollment token below, then connect the MacState app.</td></tr>" : rows)</tbody></table></div><p class="muted note">Showing the latest 100 enrollments. A device is offline after 90 seconds without contact. Compliance is device-reported.</p></section>
        <section class="columns" id="enroll"><div class="card"><p class="eyebrow">One-time enrollment</p><h2>Connect your next Mac.</h2><p class="muted">Create a token, then paste it into the MacState app. Tokens expire after 30 minutes and can be used once.</p><form method="post" action="/enrollments">\(csrf(token))<label>Enrollment label<input name="label" placeholder="Steve’s development Mac" maxlength="80" required></label><button>Create enrollment token</button></form></div><div class="card"><h2>Recent enrollment tokens</h2><ul class="tokens">\(pending.isEmpty ? "<li>No enrollment tokens yet.</li>" : pending)</ul></div></section>
        """, csrf: token)
    }
    static func enrollment(token: String, label: String, expires: Date, origin: String, csrf csrfToken: String) -> Response {
        page("Enrollment token", """
        <section class="card narrow"><p class="eyebrow">Ready to enroll</p><h1>Connect \(escape(label)).</h1><p>In the MacState app, start the local service, then open the Fleet connection section.</p><label>Server URL<code>\(escape(origin))</code></label><label>One-time enrollment token<code class="secret" id="enrollment-token">\(escape(token))</code></label><p class="muted">Shown only now. Expires \(escape(when(expires))). After enrollment, the Mac receives its own revocable device credential.</p><a class="button" href="/">Back to devices</a></section>
        """, csrf: csrfToken)
    }
    static func metadata(_ observation: FleetObservation?) -> String {
        guard let metadata = observation?.metadata else {
            return observation?.reasons.contains("missing") == true ? "Missing file" : "Unavailable"
        }
        return "\(escape(metadata.mode)) · \(metadata.uid):\(metadata.gid) · \(metadata.size) B · inode \(metadata.inode)"
    }
    static func device(_ device: Device, csrf token: String) -> Response {
        let status = state(device)
        let snapshot = report(device)
        let events = (snapshot?.events.reversed().map { event in
            """
            <article class="event"><div class="section-heading"><strong>\(escape(event.outcome.capitalized)) <span class="muted">· \(escape(event.trigger))</span></strong><time>\(escape(when(event.time)))</time></div><p>\(escape(event.details.joined(separator: ", ")))</p><details><summary>Before and after</summary><div class="comparison"><div><small>Before</small><code>\(metadata(event.before))</code></div><div><small>After</small><code>\(metadata(event.after))</code></div></div></details>\(event.failure.map { "<p class=\"error\">Failed at \(escape($0.stage)) · Replacement \($0.replacementCommitted ? "already applied" : "not applied")</p>" } ?? "")\(event.afterInspectionError.map { "<p class=\"error\">After inspection: \(escape($0))</p>" } ?? "")</article>
            """
        })?.joined() ?? ""
        return page(device.name, """
        <div class="heading"><div><a href="/">All devices</a><h1>\(escape(device.name))</h1><p class="muted">\(escape(device.platformVersion)) · Enrolled \(escape(when(device.enrolledAt)))</p></div><span class="badge \(status.1)">\(status.0)</span></div>
        <section class="metrics"><div class="card"><span>Last contact</span><strong class="date">\(escape(when(device.lastSeen)))</strong></div><div class="card"><span>Observed on device</span><strong class="date">\(escape(when(device.observedAt)))</strong></div><div class="card"><span>Approved policy</span><strong class="date">Managed file · v1</strong></div></section>
        <section class="card"><div class="section-heading"><h2>Latest reported events</h2><a href="/devices/\(device.id!.uuidString)">Refresh</a></div>\(snapshot?.error.map { "<p class=\"error\">\(escape($0))</p>" } ?? "")\(events.isEmpty ? "<p class=\"empty\">Waiting for the first agent snapshot.</p>" : events)<p class="muted note">Latest snapshot, up to 100 events. History resets when the local policy service restarts.</p></section>
        <section class="card danger"><h2>Device access</h2><p class="muted">Revoking blocks future server access. It does not stop local policy enforcement or delete files from the Mac.</p>\(device.revokedAt == nil ? "<form method=\"post\" action=\"/devices/\(device.id!.uuidString)/revoke\">\(csrf(token))<button class=\"destructive\">Revoke device credential</button></form>" : "<p>Credential revoked \(escape(when(device.revokedAt))). Enroll again to reconnect.</p>")</section>
        """, csrf: token)
    }
    static let css = """
    :root{color-scheme:light;--ink:#17273c;--muted:#607084;--line:#dfe6ec;--accent:#087d78}*{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}header{background:#11243a;color:white;padding:24px max(5vw,24px);display:flex;justify-content:space-between;align-items:center}a{color:var(--accent);text-decoration:none}header a{color:white}.brand{font-size:24px;font-weight:750;letter-spacing:-.5px}.brand span{font-size:14px;font-weight:400;margin-left:16px;color:#b4c7d8}nav{display:flex;align-items:center;gap:24px}nav form{margin:0}main{max-width:1180px;margin:40px auto;padding:0 24px}h1{font-size:clamp(28px,4vw,42px);line-height:1.15;letter-spacing:-1.2px;margin:10px 0 16px}h2{font-size:21px;margin:0 0 14px}.eyebrow{text-transform:uppercase;letter-spacing:1.8px;font-size:14px;font-weight:700;color:var(--accent)}.muted,small{color:var(--muted)}small{display:block;font-size:14px}.heading{display:flex;justify-content:space-between;align-items:center;gap:24px;margin-bottom:30px}.card{background:white;border:1px solid var(--line);border-radius:14px;padding:26px;margin-bottom:24px}.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}.metrics .card span{display:block;color:var(--muted);font-size:14px}.metrics strong{font-size:34px;display:block;margin-top:8px}.metrics .date{font-size:19px}.columns{display:grid;grid-template-columns:1fr 1fr;gap:24px}.section-heading{display:flex;justify-content:space-between;align-items:center;gap:16px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th{font-size:14px;color:var(--muted);padding:12px;border-bottom:1px solid var(--line)}td{padding:18px 12px;border-bottom:1px solid var(--line);font-size:15px}.device{font-weight:650}.badge{display:inline-block;font-size:14px;border-radius:20px;padding:5px 12px;background:#eef2f5;white-space:nowrap}.success{color:#146b53;background:#e7f5ee}.warning{color:#8b5b08;background:#fff3d9}.error{color:#b03935}.empty{padding:32px;color:var(--muted);text-align:center}.note{font-size:14px;margin-bottom:0}label{display:block;font-size:14px;font-weight:600;margin:18px 0}input{display:block;width:100%;font:inherit;margin-top:7px;border:1px solid #bdcbd6;border-radius:8px;padding:11px 13px;background:white;color:var(--ink)}button,.button{display:inline-block;background:var(--accent);color:white;border:0;border-radius:8px;padding:11px 18px;font:600 15px -apple-system,BlinkMacSystemFont,sans-serif;cursor:pointer}button.quiet{color:var(--accent);background:#eaf5f4}header button.quiet{background:#223c55;color:white}.login{max-width:460px;margin:60px auto;padding:36px}.narrow{max-width:760px;margin:40px auto}.tokens{list-style:none;padding:0}.tokens li{display:flex;justify-content:space-between;align-items:center;padding:14px 0;border-bottom:1px solid var(--line);gap:12px}.tokens form{margin:0}code{display:block;font:14px/1.7 ui-monospace,SFMono-Regular,monospace;overflow-wrap:anywhere}.secret{background:#eff7f6;border:1px solid #b6ded9;border-radius:8px;padding:16px;font-size:16px;user-select:all}.event{border-top:1px solid var(--line);padding:20px 0}.event time{font-size:14px;color:var(--muted)}.comparison{display:grid;grid-template-columns:1fr 1fr;gap:20px;padding:16px 0}summary{color:var(--accent);font-size:14px;cursor:pointer}.danger{border-left:3px solid #b03935}.destructive{background:#a93c38}footer{max-width:1180px;margin:24px auto 40px;padding:0 24px;font-size:14px;color:var(--muted)}a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid #40b8ac;outline-offset:3px}@media(max-width:750px){.metrics,.columns,.comparison{grid-template-columns:1fr}.heading{align-items:flex-start;flex-direction:column}header{padding:20px}.brand span{display:none}.event .section-heading{align-items:flex-start;flex-direction:column}main{margin-top:26px;padding:0 16px}}
    """
}
