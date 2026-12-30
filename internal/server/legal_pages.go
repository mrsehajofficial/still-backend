package server

import "net/http"

func writeHTMLPage(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + title + ` — Still</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:740px;margin:40px auto;padding:0 20px;line-height:1.65;color:#111;background:#fafafa}h1,h2{color:#0b0b0c}a{color:#5b5ce6}code{background:#eee;padding:2px 6px;border-radius:4px}.card{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px;margin:16px 0}</style></head><body>` + body + `</body></html>`))
}

func registerLegalRoutes(r interface {
	Get(pattern string, h http.HandlerFunc)
}) {
	r.Get("/privacy", func(w http.ResponseWriter, _ *http.Request) {
		writeHTMLPage(w, "Privacy Policy", `
<h1>Still — Privacy Policy</h1>
<p><strong>Effective Date:</strong> December 30, 2026 &nbsp;|&nbsp; <strong>App:</strong> Still (<code>com.still.app</code>)</p>
<div class="card">
<h2>Summary</h2>
<p>Still is a private, distraction-free messaging app with no Reels, feeds, Explore tab, ads, or recommendation algorithms. We collect only the minimum operational metadata required to deliver messages, calls, and account security.</p>
</div>
<h2>Data We Process</h2>
<ul>
<li><strong>Account information:</strong> Email address, username, display name, bio, status text, and Argon2id password hash.</li>
<li><strong>Messaging &amp; media metadata:</strong> Sender/recipient identifiers, conversation membership, sequence numbers, timestamps, encrypted ciphertext envelopes, encrypted attachment sizes/object keys, and call log metadata. Message content and attachment bytes are encrypted on your device in Still v1.5.0+ (note: legacy pre-1.5.0 beta messages used transport encryption only).</li>
<li><strong>Push notifications:</strong> Firebase Cloud Messaging (FCM) device tokens receive opaque data-only wake-up signals containing no message plaintext.</li>
<li><strong>Security &amp; abuse prevention:</strong> Active device list, IP-based rate-limiting counters in Redis, and voluntary abuse report submissions.</li>
</ul>
<h2>Your Rights &amp; Deletion</h2>
<p>You can delete your account directly inside the Still app (Profile → Security → Delete account) or follow the instructions at <a href="/account-deletion">/account-deletion</a>. Deleting your account removes your profile, devices, sessions, prekeys, friendships, and uploaded encrypted attachment blobs.</p>
<h2>Contact</h2>
<p>Privacy questions: <a href="mailto:privacy@still.app">privacy@still.app</a> &nbsp;|&nbsp; Security: <a href="mailto:security@still.app">security@still.app</a></p>
`)
	})

	r.Get("/terms", func(w http.ResponseWriter, _ *http.Request) {
		writeHTMLPage(w, "Terms of Service", `
<h1>Still — Terms of Service</h1>
<p><strong>Effective Date:</strong> December 30, 2026 &nbsp;|&nbsp; <strong>App:</strong> Still (<code>com.still.app</code>)</p>
<p>By using Still, you agree to use the service lawfully and respectfully. You must be at least 13 years old (or the minimum age required in your country) to create an account.</p>
<h2>Acceptable Use</h2>
<ul>
<li>Do not use Still for spam, harassment, impersonation, malware, threats, illegal content, or child sexual abuse material (zero tolerance).</li>
<li>Do not attempt to bypass rate limits, drain other users' cryptographic prekeys, or probe server infrastructure.</li>
</ul>
<h2>Service Availability</h2>
<p>Still is provided "as is" while continuously hardened for reliability. We reserve the right to suspend accounts that violate our Acceptable Use policy or abuse infrastructure.</p>
<h2>Contact</h2>
<p>Support: <a href="mailto:support@still.app">support@still.app</a></p>
`)
	})

	r.Get("/account-deletion", func(w http.ResponseWriter, _ *http.Request) {
		writeHTMLPage(w, "Account Deletion", `
<h1>Still — Account Deletion</h1>
<div class="card">
<h2>Delete Directly In-App (Instant)</h2>
<ol>
<li>Open <strong>Still</strong> (<code>com.still.app</code>) and sign in.</li>
<li>Go to <strong>Profile</strong> → <strong>Security &amp; Account</strong> → <strong>Delete account</strong>.</li>
<li>Confirm with your current password.</li>
</ol>
</div>
<h2>What Is Deleted Immediately</h2>
<ul>
<li>Your user profile, email, username, password hash, TOTP secret, and recovery codes.</li>
<li>All linked devices, active sessions, prekeys, and FCM push tokens.</li>
<li>All friendship edges, blocks, and group memberships.</li>
<li>All encrypted attachment blobs uploaded by your account (<code>/data/blobs</code>).</li>
</ul>
<p>Shared conversation history and call logs retain anonymized placeholder entries (<code>sender_id = NULL</code>) so other participants' threads remain structurally intact without retaining your personal identity.</p>
<h2>Cannot Access Your App?</h2>
<p>Email <a href="mailto:privacy@still.app">privacy@still.app</a> from your registered email address with subject <code>Delete Still Account</code>. Requests are verified and completed within 7 days.</p>
`)
	})

	r.Get("/support", func(w http.ResponseWriter, _ *http.Request) {
		writeHTMLPage(w, "Support", `
<h1>Still — Support</h1>
<p>Need help with your account, notifications, calls, or safety reports?</p>
<ul>
<li>General support: <a href="mailto:support@still.app">support@still.app</a></li>
<li>Privacy &amp; data requests: <a href="mailto:privacy@still.app">privacy@still.app</a></li>
<li>Security disclosures: <a href="mailto:security@still.app">security@still.app</a></li>
</ul>
<p>Legal links: <a href="/privacy">Privacy Policy</a> · <a href="/terms">Terms of Service</a> · <a href="/account-deletion">Account Deletion</a></p>
`)
	})
}
