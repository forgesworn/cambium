# Changelog

## 0.9.2 (2026-12-25)

- The first approval after a quiet spell no longer waits on a relay that is down. With more than one
  paired relay, one that did not answer held every message up for ten seconds, about 40 seconds in
  all. Cambium now checks which relays are up and uses those; the pairing itself is not changed.
- When a website asks again, the approval screen now shows the new request. Before, an earlier
  request left unanswered stayed on screen and the new one was dropped, so approving it sent the
  website an answer it was no longer waiting for.
- The approval screen describes ForgeSworn's own event kinds in words, such as signing in to a site or
  proving that you own a library. The kind number still shows in the details.

## 0.9.1 (2026-10-30)

- A request approved late in Heartwood's 30-second on-device window now reaches the app that
  asked. A visible request waits 45 seconds instead of 20, so the board's own answer, a signature
  or its own timeout, arrives before the phone gives up while the board is still asking. Silent,
  already-approved requests keep their 15-second bound, and an unreachable signer is still
  reported within 20 seconds.

## 0.9.0 (2026-10-13)

- Native approval can be once, hourly, daily or indefinite, with optional method and event-kind
  restrictions. Existing approvals keep their previous meaning; websites remain one-shot.
- Approval sheets explain common requests and offer bounded, temporary request details.
- Paired identities show connection health and last contact, with authenticated connection tests
  and a reconnect action. Supported signers can update NIP-46 transport relays securely.
- Rename an existing identity and edit an app's scope, expiry or confirmed identity binding.
  Atomic checks prevent stale approval and management dialogs overwriting a newer choice.
- Activity logs include safe failure categories and timings, filters and explicitly reviewed
  diagnostic reports that exclude payloads, secrets and identifying app/identity names.
- Native NIP-55 batches return ordered results. Additional requests without reliable Android
  caller attribution require visible one-shot consent rather than borrowing a remembered grant.

## 0.8.0 (2026-10-12)

- Refresh the pairing, connected-apps, activity-log and phone-unlock screens with clearer
  sections, labelled inputs, larger controls and colours that follow the system light/dark theme.
- Approval panels name the identity and scroll with enlarged text. Identity labels wrap and
  decision buttons stack on narrow screens or with larger system text. Native requests explain
  remembered approval and website requests remain visibly one-shot. Signing, pairing, permission
  and unlock rules are unchanged.

## 0.7.1 (2026-09-26)

- The check code stays on screen once enrolment finishes, labelled and with a reminder that it
  should match the board and Sapwood, instead of disappearing as soon as the board's answer is
  confirmed. It clears when the owner leaves the screen.
- Release builds no longer embed git metadata, so the APK built by F-Droid matches the one
  published here whatever checkout it was built from.

## 0.7.0 (2026-09-26)

- Adding a phone now scans Sapwood's own invite QR instead of the other way round: "Add a phone"
  in Sapwood shows a one-off invite, and this phone's "Scan Sapwood's code" reads it, builds its
  usual enrolment, seals it with NIP-44 to a fresh throwaway key, and publishes the reply once to
  the invite's relays, with a Retry if no relay accepts it. From there it is exactly as before:
  waiting for the board's hand-off, then the five request words, then the check code. Scanning a
  bunker link or another phone's own enrol code here gets a wrong-direction message; "Show a code
  instead" keeps the original phone-shows-a-QR flow for a Sapwood with no camera-visible screen.

## 0.6.0 (2026-09-25)

- Enrolling this phone for unlock over the relay. A Heartwood on 0.18.0-beta.19 or later shows a
  five-word request code on its "ADD UNLOCK PHONE" card, derived from the one-off key this phone
  made; Cambium now shows the same five words next to the enrol code. Compare them before holding
  the board's button: a browser's copy proves nothing. If the board says it added the phone but
  nothing arrives here, revoke the id in Sapwood.
- Phone labels are transliterated to printable ASCII (accents and fullwidth forms to their plain
  base, anything else dropped), matching what the firmware accepts.
- Relays learned from a board's relay-update message wait a random 30 seconds to 10 minutes before
  Cambium connects to them, so a new relay cannot tie this phone's first connection to the moment
  the board's broadcast reached it. Relays Cambium already knows connect at once, and a genuine
  unlock prompt's own relays are trusted straight away, so unlocking is never delayed.

## 0.5.0 (2026-09-24)

- Phone unlock. A Heartwood (0.18.0-beta.17 or later) that restarts locked after a power cut can
  ask this phone to unlock it: a notification with the board's restart reason, network and restart
  count, then one tap and the phone's screen lock (PIN, password or strong biometric). The unlock
  secret sits under a Keystore key that needs that authentication for every use; lock messages are
  read unfiltered and matched locally; each unlock goes out from a throwaway key, to that board's
  own relays. Enrolment shows a six-character check code to compare with Sapwood. Set up from a
  paired signer's row; Sapwood's enrolment panel is not released yet
  (`scripts/phone-unlock.mjs enrol-for` in heartwood-esp32 stands in for it).
- The keep-warm service now says when a paired signer has gone quiet (two failed scheduled checks
  in a row), and runs whenever a board is set up for phone unlock. It also restarts itself after
  an app update instead of waiting for the next reboot.
- Screens no longer start under the status bar on Android 15 and later.
- The store description now says 64-bit Android 8.1+ devices: the APK ships arm64-v8a and
  x86_64 only, so 32-bit ARM phones were never able to install it despite the old wording.

## 0.4.3 (2026-08-14)

- Relay AUTH is now idle-only best effort: Cambium admits at most one distinct NIP-42 challenge per
  identity, never retries it internally, and opens a 60-second per-identity circuit after a
  transport failure. New challenges fail fast during the cooldown while posts, reactions,
  encryption, and exact cached AUTH duplicates remain available.
- Repetitive AUTH-unavailable warnings are aggregated per calling app instead of flooding logcat
  during an Amethyst relay burst.

## 0.4.2 (2026-08-14)

- Stale NIP-46 sessions are now discarded after a transport failure and rebuilt before the next
  request after a long idle. A caller which expires during reconnect can no longer cause its
  abandoned signing operation to run a second time in the background.
- Concurrent copies of the same NIP-42 relay-authentication event now share one Heartwood call and
  briefly reuse that exact signed result. The cache is bounded, per identity, and applies only to
  kind 22242; posts, reactions, and arbitrary signing requests are never cached.

## 0.4.1 (2026-08-14)

- Approved Amethyst requests no longer turn provider overload into a second wave of foreground
  signer intents. Cambium returns a terminal unavailable result, bounds both provider and intent
  work, and drops queued calls whose clients have already timed out.
- User-initiated signing and encryption now keep a reserved queue slot and run ahead of relay AUTH
  and background decrypt work. Identical decrypts queued together share the first result, and
  deterministic decrypt or policy failures are no longer reconnected and executed twice.

## 0.4.0 (2026-08-13)

- Websites can now use Cambium through NIP-55 `nostrsigner:` links. Cambium parses the browser
  request parameters, asks for an explicit one-shot approval, and returns a signature, signed
  event, or `Signer1` gzip envelope through a validated HTTPS callback. When there is no callback,
  it copies the result to the clipboard.
- Browser requests never inherit or create a remembered permission for Chrome (or any other
  browser). The approval sheet identifies the callback host and makes the one-shot boundary clear.
  Native Android intent and content-provider permissions are unchanged.
- Minimal NIP-55 web events now sign correctly when they omit `pubkey`, `created_at`, or `tags`,
  as the specification's own example does. Cambium fills the pubkey from the exact paired identity
  proved by the NIP-46 handshake before passing the event to rust-nostr.

## 0.3.6 (2026-08-13)

Pairing fix. Cambium could not pair with a signer that answers `connect` by echoing the bunker
URI's secret, which is what current NIP-46 specifies and what Heartwood's firmware does.

- The rust-nostr dependency moves from 0.44.2 to 0.44.8. The older build accepted only the
  literal `ack` as a `connect` result and refused the secret echo, so pairing ended in
  "Unexpected response" against a spec-following signer. Both forms are accepted now, so
  signers on either convention pair. Verified against live hardware and against `nak bunker`,
  which still answers `ack`.

## 0.3.5 (2026-08-13)

Review hygiene from F-Droid inclusion feedback. No behaviour changes.

- The `ACCESS_NETWORK_STATE` permission is no longer requested. It was scaffold boilerplate:
  nothing in Cambium or its dependencies reads network state, so the app now asks only for
  what it uses.
- The Gradle wrapper now pins the distribution's SHA-256 (`distributionSha256Sum`), so a fresh
  build verifies the Gradle download before running it. Requested in F-Droid review.

## 0.3.4 (2026-08-12)

F-Droid inclusion fix. No behaviour changes.

- Release APKs no longer embed the Play Store dependency metadata block (an encrypted blob only
  Google can read). F-Droid's scanner rejects binaries carrying it, and it served no purpose for
  an app that is not on the Play Store.

## 0.3.3 (2026-08-09)

Security fixes from a full review.

- A `current_user` naming one of your other paired identities no longer forwards silently: an
  approval only ever covers the identity it was granted for, so a cross-identity request now
  asks (with the rebind warning) instead of signing as an identity the approval never covered.
- The activity log screen is now behind the app lock like everything else, and no longer
  appears in recents.

## 0.3.2 (2026-07-10)

Polish on the 0.3.1 fixes.

- The approval sheet now warns live whenever the selected identity differs from the app's
  existing binding, including when the picker is moved by hand, not just on its default.
- Activity log writing is a single process-wide writer fed by a non-blocking queue.
- Queue-shed log lines now name which identity's queue is shedding.
- Faster hex encoding on the request path; a build-time guard against the recurring illegal
  "--" inside XML comments.

## 0.3.1 (2026-07-10)

Fix release from the completed 0.3.0 review.

- A first-time burst of concurrent requests against a newly paired identity could construct
  duplicate session workers and leak the losers; session creation is now atomic.
- The approval sheet's identity picker now defaults to the app's existing binding (after a
  `current_user` match) instead of the first pairing, and says when a different identity is
  selected, so a routine re-approval cannot silently rebind an app.
- Activity log writes are now serialised process-wide and never block the request path; silent
  cache hits are no longer logged (they would crowd out real entries).
- Removing the last pairing from its row now stops the keep-warm service immediately.
- Less repeated work per request on the intent path; shared hex encoding; dead code removed.

## 0.3.0 (2026-07-10)

- Multiple identities: pair each Heartwood identity separately (each bunker URI is one identity).
  Apps bind to an identity at approval; the NIP-55 `current_user` field (npub or hex) selects the
  identity per request. Cambium never substitutes identities silently: a request naming an
  identity it does not hold is refused, and an ambiguous request asks. Each identity gets its own
  isolated connection, request queue and decrypt cache.
- Activity log: an on-phone, metadata-only record of signer activity (app, method, event kind,
  identity, outcome). No event content, plaintext or ciphertext is ever stored. Toggle off or
  clear at any time.
- App lock: an optional biometric or device-credential gate on the management screen and on
  approval decisions. Background signing for already-approved apps is never gated.
- Existing 0.2.x pairings and app approvals migrate automatically.

## 0.2.0 (2026-07-09)

First signed release.

- `decrypt_zap_event`: private zaps sent to your identity now decrypt (DIP-03, recipient path).
  Cambium unpacks the zap request's `anon` tag locally and asks Heartwood for an ordinary
  nip04_decrypt. Viewing your own *sent* private zaps is permanently out of reach over NIP-46
  and fails as a normal decrypt error.
- Keep connection warm: an optional, off-by-default foreground service holds the signer session
  between requests, so silent signing skips the reconnect penalty. Survives reboots when enabled.
- Persistent denial: the approval sheet gains an "always deny this app" action. Denied apps get
  a terminal rejection on every path instead of a repeating approval sheet. A connected-apps list
  on the pairing screen shows every remembered choice with a Forget action.
- The first-approval sheet now shows the permissions a client asked for at login. Display only:
  Heartwood's own policy decides what actually gets signed.
- Decrypt results are cached (successes always, provably-permanent failures too), so re-reads of
  the same messages answer instantly instead of costing a relay round trip each.
- Requests from already-approved apps process genuinely invisibly: no flash, no dimmed overlay.
- Hardening: a malformed zap request can no longer crash the provider; a stray back-press can no
  longer swallow an in-flight request's result.

## 0.1.0 (2026-07-08)

Initial scaffold: pairing (QR scan or paste), NIP-46 client with a shared kept-warm session,
NIP-55 intent handling (`get_public_key`, `sign_event`, `nip04`/`nip44` encrypt/decrypt), silent
content-provider path for approved apps. Unreleased.
