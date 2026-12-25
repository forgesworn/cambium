# Cambium

Android NIP-55 signer proxy. Holds no user keys; cryptographic results come from a paired Heartwood
hardware signer over NIP-46 (Nostr relays), with only safe exact repeats served from bounded caches.
See `README.md` for the security model and pairing flow.

## Build & test

```bash
./gradlew :app:testDebugUnitTest   # unit tests: JVM only, no emulator needed
./gradlew :app:assembleDebug       # debug APK
./gradlew :app:installDebug        # install on an attached device/emulator
```

`local.properties` must set `sdk.dir` to the local Android SDK. Requires JDK 21.

`checkXmlCommentHyphens` (in `app/build.gradle.kts`, wired into `preBuild` -- runs on every build,
not a separate step to remember) fails the build if any XML comment under `src/main` contains a
literal `--`, which is illegal per the XML spec and something Android's resource merger/data-binding
parser reject outright rather than warn about. A cheap guard: this exact mistake (an em-dash-style
`--` used as a sentence separator inside a multi-line comment) was hand-introduced and caught only
by the build itself failing several times over the course of review.

## Architecture

```
Android apps              Websites
        | NIP-55 native      | nostrsigner: callback / clipboard
        +--------------------+
     Cambium
        | NIP-46 over relays (NIP-44 envelopes)
   Nostr relay(s)  <--  Heartwood (WiFi-standalone)
```

- `pairing/BunkerUri.kt` -- pure Kotlin `bunker://` URI parser. No Android, no rust-nostr:
  rust-nostr ships native code per ABI and cannot load on a host JVM, so anything touching it is
  unusable in plain unit tests. This file stays JVM-testable so the parser can be exercised fast.
- `pairing/PairingStore.kt` -- persists every paired Heartwood identity (signer pubkey, relays,
  secret, an optional user label) and the per-app permission state in `EncryptedSharedPreferences`,
  each as a single encrypted JSON blob (`kotlinx.serialization`) rather than one preference key per
  field. Calls into `signer.ClientKeys` for key generation rather than importing rust-nostr itself
  (see below). All pairings currently share **one** Cambium client keypair (`ensureClientKeys`) --
  one NIP-46 client identity presented to every paired bunker, not one per identity -- generated
  once and reused; `Pairing.clientSecretKeyHex`/`clientPublicKeyHex` carry the same value on every
  entry, kept per-`Pairing` so single-`Pairing` call sites don't need a second lookup.

  Per-app state is a tri-state -- `AppPermissionState.APPROVED`/`DENIED`, or `null` meaning "ask"
  -- plus, for an approval, which paired identity it was approved for (`AppPermission.boundIdentityPubkeyHex`;
  denial carries no binding, since it blocks the app outright regardless of identity).
  `approve`/`deny`/`forget` are one-line callers of a private `setPermission(packageName, permission: AppPermission?)`.

  `addPairing(bunkerUri, label)` upserts by signer pubkey (re-pairing refreshes relays/secret in
  place rather than duplicating; omitting `label` on a re-pair keeps whatever label the entry
  already had). `removePairing(signerPubkeyHex)` also forgets any app bound to that identity --
  keeping a remembered approval bound to an identity that no longer exists risks a future silent
  fallback to a *different* identity (see `IdentityRouting`), so it is cleared outright rather than
  left dangling. `clearAll()` is a full reset (every pairing, every permission, the keep-alive
  toggle, and the client keypair itself) -- the same "forget everything" `MainActivity`'s "Unpair
  all" action triggers, matching what unpairing the single 0.2.x pairing used to do.

  `ensureMigrated` transparently upgrades 0.2.x's single-pairing schema (flat `signer_pubkey_hex`/
  `relays`/`secret` keys, `allowed_packages`/`denied_packages` `StringSet`s) to the list-of-pairings
  schema on first read after an upgrade, checked once per `PairingStore` instance and a no-op
  forever after the new JSON key exists. The actual transform is pure and lives in
  `PairingMigration.kt` so it is JVM-testable independent of `EncryptedSharedPreferences`; this
  class's job is just reading the old flat keys, calling it, and writing the result -- the new JSON
  and the removal of every old key happen in one `Editor`/`apply()`, so a process death mid-migration
  cannot leave the store readable under neither schema.
- `pairing/PairingMigration.kt` -- pure Kotlin (no Android): the 0.2.x-to-0.3.0 schema transform
  itself, see `PairingStore.ensureMigrated`. The migrated pairing gets no label (falls back to a
  truncated npub for display). Every previously-approved package migrates bound to the migrated
  pairing's identity, since it was the only identity that existed; denied packages carry no
  binding, matching denial's identity-agnostic meaning everywhere else.
- `pairing/IdentityRouting.kt` -- pure Kotlin (no Android): decides which paired identity a NIP-55
  request routes to, shared by `SignerActivity` and `SignerProvider`. `normaliseCurrentUser`
  accepts NIP-55's `current_user` extra as either an npub or 64-hex pubkey (Amber accepts both),
  decoding npub via `Bech32.decode(_, expectedHrp = "npub")`; garbage input and "a well-formed
  pubkey we don't have" are deliberately indistinguishable to `resolve` -- both refuse rather than
  guess. `resolve`'s precedence: an explicit `current_user` match wins outright; otherwise the
  calling app's bound identity; otherwise the sole pairing, if there is exactly one. A
  `current_user` naming an identity we don't have is `Result.UnknownCurrentUser`, never falling
  through to the binding or the sole pairing -- signing with a different identity than explicitly
  named would be worse than refusing. Two or more pairings with neither a match nor a binding is
  `Result.Ambiguous` for the same reason. Both callers collapse every non-`Resolved` outcome to
  "defer/ask" -- `SignerProvider` has no way to ask which identity was meant from the silent path
  at all, and `SignerActivity` can only show the picker on the *first* intent of an activity
  instance (see `nip55/IntentGate.kt`).
- `signer/HeartwoodClient.kt` -- **one of only two files that import `rust.nostr.sdk`** (the other is
  `signer/UnlockRelay.kt`, below). Wraps
  `NostrConnect` (rust-nostr's NIP-46 client) behind the `HeartwoodClient` interface so the
  implementation can be swapped or faked without touching pairing storage or the NIP-55 surface.
  Also hosts `ClientKeys` (ephemeral keypair generation) and `npubDisplay` for the same reason:
  they are rust-nostr operations, so everything else calls into this file instead of importing
  `rust.nostr.sdk` directly. `Pairing.displayLabel()` (`label` if the user set one, else
  `npubDisplay(signerPubkeyHex)`) lives here too, next to `npubDisplay` -- the one place display
  falls back, so `MainActivity`'s pairing list, its connected-apps rows, and the approval sheet's
  identity picker all agree on what a pairing is called. `HeartwoodSession` is now just the app's
  process-wide `SessionRegistry` instance (below), wired to `RustNostrHeartwoodClient` and logcat
  -- it exists so `SignerActivity` and `SignerProvider` agree on a single instance without either
  owning it; all actual behaviour lives in `SessionRegistry`.
- `signer/SessionRegistry.kt` -- pure Kotlin (no Android, no rust-nostr), JVM-tested
  (`SessionRegistryTest`, against a fake `HeartwoodClient` -- the NIP-46 client is injected via
  the constructor's `clientFactory`, log lines via `logWarning`, and its timeout, idle, cache-TTL
  and circuit-break durations are constructor parameters so tests can shrink them): the registry
  of per-identity sessions, keyed
  by signer pubkey -- from 0.3.0 on Cambium pairs more than one Heartwood identity, and each
  one's NIP-46 connection, admission control, and decrypt cache must stay fully isolated: a burst
  against identity A must never shed or slow down identity B, and a decrypt cached while talking
  to A must never leak into B's answers. The private `Session` class is exactly the single-pairing
  design `HeartwoodSession` used to *be* before 0.3.0, now instantiated once per signer pubkey
  (`sessions.computeIfAbsent(pairing.signerPubkeyHex) { Session(it) }`) instead of once for the
  whole app -- every invariant below still holds, just scoped to one identity's worker instead of
  the app's only worker. A live test against a real device showed a fresh session per request cost
  multiple seconds each, hence keeping one warm at all. `computeIfAbsent` specifically, not
  Kotlin's `getOrPut` extension: `getOrPut` is plain get-then-put with no atomicity of its own
  even on a `ConcurrentHashMap`, so two threads racing it for the same brand-new identity (a
  first-time burst of concurrent requests against a freshly paired identity is exactly the
  trigger) could each construct a `Session` (spinning up its own worker thread) before either
  `put()` ran -- the loser's `Session`, and its thread, would be silently overwritten in the map
  and leaked, with nothing left holding a reference to ever shut it down. `computeIfAbsent` is
  atomic per key on a real `ConcurrentHashMap`. `Session` takes the signer pubkey as a
  constructor parameter purely to give itself a short log tag (`recordShed`'s "shed: queue full"
  line otherwise had no way to say *which* identity's queue) -- the registry's map key lives in
  the sessions map, not in `Session` itself.

  `trySilent`/`withClient` return a `HeartwoodOutcome<String>` (`.result` is the same
  `HeartwoodResult<String>` either call always returned pre-0.3.0), not a bare `HeartwoodResult`,
  so that a `Cached` answer is distinguishable from a `Fresh` one -- the activity log
  (`log/ActivityLog.kt`'s `outcomeFor`) needs an accurate `SIGNED`-vs-`ANSWERED_FROM_CACHE`
  outcome rather than a guess, and there was previously no way for a caller to tell the two apart.

  Within a `Session`, every call is handed to exactly one dedicated worker coroutine on its own
  single-thread dispatcher, running in a `CoroutineScope` with no parent, so nothing a caller does
  can ever cancel work already handed to it; a caller gets its result via a `CompletableDeferred`
  and only ever cancels *its own wait* on that, never the underlying job. This exists because of a
  live-test finding: under a burst of ~10 concurrent provider queries (Amethyst querying while the
  user typed a reply), an earlier mutex-guarded design still let a caller's own `withTimeoutOrNull`
  cancel the very coroutine that was mid-FFI-call, since a mutex only serialises *entry*, not the
  calling coroutine's own cancellation reaching through it. Two requests came back
  `Protocol(unauthorised)` (consistent with a half-torn-down call) and the process died outright
  once with no Java exception -- suspected native wedge from a cancelled in-flight rust-nostr call,
  which is not documented as cancellation-safe. `trySilent` (used by `SignerProvider`) additionally
  sheds load *per identity*: at most 3 calls can be queued or running against that identity, while
  background traffic can consume only 2 slots and relay AUTH only 1, preserving capacity for an
  interactive sign or encryption request. Work is priority-ordered, so interactive requests run
  ahead of background decrypts and AUTH once the current non-cancellable call completes. A burst
  against one paired signer can never shed a request against another.
  `RustNostrHeartwoodClient` itself also wraps every actual FFI call in
  `withContext(NonCancellable + Dispatchers.IO)` as a second, independent line of defence, since
  rust-nostr's own `NostrConnect` constructor already takes a `Duration` that bounds each relay
  round trip internally -- there was never a need for a JVM-side timeout that could cancel the
  call out from under the native code.

  `MainActivity`'s pairing test deliberately uses its own disposable client instead of
  `HeartwoodSession` (it is testing a URI that has not been saved yet, so there is no persisted
  `Pairing` to key a session on), then calls `HeartwoodSession.shutdown(signerPubkeyHex)` after
  saving so the next real request against that identity reconnects fresh rather than reusing a
  stale client -- relevant on a re-pair; a brand new identity has no session to discard yet. It is
  not routed through any worker queue -- it is a single, foreground, user-initiated action that
  never overlaps with itself -- but it does get the same `NonCancellable` protection as everything
  else. `shutdownAll()` drops every identity's session at once, used by `MainActivity`'s "Unpair
  all" action (`PairingStore.clearAll()`).

  Continued daily use surfaced a third finding: Amethyst re-requests the same nip04/nip44 decrypt
  repeatedly while browsing, including legacy content that will never decrypt ("Could not
  decrypt" items), each retry costing a full round trip. Both `trySilent` and `withClient` now
  consult `DecryptCache` (see `DecryptCache.kt`) *before* the queue at all when the caller passes
  a `CacheableDecrypt` key -- a hit answers instantly, never reaching the worker. Successes are
  always cached; failures are cached only when `isDeterministicDecryptFailure` recognises the
  firmware's "decryption failed" wording -- a timeout, a connect error, or an "unauthorised"
  refusal are all transient/repairable and must never be cached. Signs and encrypts are never
  cacheable (nonce freshness). Each `Session` instantiates its own `DecryptCache` in its
  constructor, which is what makes the cache partitioned per pairing -- there is no shared cache
  instance for two identities' entries to collide in, by construction, not by a key that happens to
  include the signer pubkey. `HeartwoodSession.shutdown(signerPubkeyHex)` clears that one
  identity's cache alongside its session. Exact NIP-42 AUTH events also coalesce behind a bounded
  striped lock and reuse the same signed result for 60 seconds; arbitrary events are never cached.
  Distinct AUTH is idle-only best effort: at most one is admitted, it is never retried internally,
  and a transport failure opens a 60-second per-identity circuit while exact cache hits and ordinary
  user work remain available. Admission-control shedding logs a rate-limited summary line (about
  once a minute) so future tuning has real data without flooding logcat.
- `signer/DecryptCache.kt` -- pure Kotlin (no Android), JVM-testable: a small in-memory LRU
  (~512 entries, keyed on method + counterparty pubkey + a sha-256 of the payload so the key size
  is bounded regardless of payload length) plus `isDeterministicDecryptFailure`, the classifier
  that decides whether a failure is safe to cache.
- `nip55/Nip55Request.kt` -- pure Kotlin parser from a plain `RawSignerIntent` data class to a
  sealed `Nip55Request`. JVM-testable; the actual `android.content.Intent` mapping is a single
  private extension function in `SignerActivity.kt`.
- `nip55/WebNip55Request.kt` -- pure Kotlin, JVM-tested browser transport boundary. It recognises
  the query-parameter form of `nostrsigner:`, percent-decodes payload and options, validates return
  type/compression and permits callbacks only to HTTPS origins (plus loopback HTTP for local
  development). `WebNip55ResultBuilder` extracts an event signature or returns the complete event,
  builds `Signer1` + base64(gzip(event)) when requested, and produces either a callback URI or a
  clipboard action. It contains no Android classes so the actual wire strings are tested directly.
- `nip55/IntentGate.kt` -- pure Kotlin (no Android), JVM-tested: `SignerActivity`'s decision
  table. `plan(permission, pairings, parsed, canAsk)` returns a sealed `Plan` --
  `Forward(pairing)`, `AskUser`, or `Reject(reason)` -- and `silentFor(permission, plan)` decides
  whether the first intent's window needs decorations at all. Extracted so the look-ahead that
  picks the window theme and the dispatch that later acts on the request consume one shared
  decision and can never disagree; `canAsk` is what makes an unresolvable identity ask on the
  first intent but reject on a later one arriving on an already-invisible window. A caller with
  no remembered choice is never silent even when the plan is already a rejection -- first contact
  keeps the visible window so a not-paired mistake gets its toast rather than a silent no-op.
- `nip55/ProviderGate.kt` -- pure Kotlin (no Android), JVM-tested: `SignerProvider`'s decision
  tables. `resolveCaller` is the caller tri-state (approved-with-binding / terminal rejected /
  defer-to-intent); `answerFor` maps a forward's `HeartwoodOutcome` onto the three-way cursor
  contract: a success returns the value, policy refusals and deterministic decrypt failures are
  terminal rejections, and queue pressure, timeout, circuit-open and other technical failures are
  terminal unavailable responses. The unavailable row deliberately prevents an approved client's
  silent-path failure from being amplified into a foreground intent. `isDeclinedDraft` holds the
  NIP-37 draft-decline constant. The provider keeps its diagnostic logging around these calls.
- `nip55/SignerActivity.kt` -- exported activity handling `nostrsigner:` intents. Genuinely
  invisible for a caller with *any* remembered choice, approved or denied: `Theme.Cambium.Invisible`
  is swapped in via `setTheme` before any window setup, no content view is ever set. An approved
  caller's request runs on `HeartwoodSession`'s worker with a `setResult`/`finish()` at the end; a
  denied one is rejected immediately, no Heartwood call at all -- daily use showed the
  translucent/dimmed `Theme.Cambium.Dialog` overlay (still used only for a caller with *no*
  remembered choice yet) appearing on every subsequent request otherwise, not just at login.
  `singleTop` with `onNewIntent` handling, since a client can fire a second request before the
  user dismisses the first (e.g. `sign_event` right after `get_public_key`).

  The same activity also handles NIP-55 browser links. `IncomingNip55RequestParser` separates web
  query parameters from native extras before the decision table runs. Web requests are always
  passed to `IntentGate` with no package permission, so they always ask visibly and can never
  inherit or create approval for the browser package. The sheet names the validated callback host,
  hides "always deny", and states that approval is one-shot. On success, the activity opens the
  validated callback or copies the result to the clipboard; rejection has no result payload because
  NIP-55 defines no browser rejection callback. A web request racing into an already-invisible
  native `singleTop` instance fails closed rather than trying to reuse its theme or permission.

  A website asking again while its earlier request is still unanswered *replaces* it
  (`IntentGate.laterWebRequest`): the page has stopped waiting for the first, so approving that one
  would send an answer nobody accepts. Approve is held for a moment after the swap, because the
  request can change under a finger already on its way down. A native app's request, an approved
  request still with the signer, and an unreadable link are all left alone.

  `silent` is decided once in `onCreate`, before any window setup, and is no longer a plain
  function of the caller's remembered choice alone the way it was pre-0.3.0: the first intent's
  `IntentGate.plan` (see `nip55/IntentGate.kt`) also looks ahead at whether its identity routing
  (see `IdentityRouting`) will actually resolve, and `IntentGate.silentFor` turns that plan into
  the verdict. An approved caller whose `current_user` cannot be resolved must fall back to the
  visible sheet rather than guess an identity -- which is only possible if the invisible theme
  was never applied in the first place, since switching a visible theme for an invisible one (or
  the reverse) after the window already exists is unreliable either way. A later `onNewIntent`-
  delivered request that hits the same routing failure on an already-silent-themed window instead
  rejects outright (`IntentGate.plan` with `canAsk = false` returns
  `Reject(UNRESOLVED_IDENTITY)`) -- there is no reliable way to grow a sheet's decorations onto an
  invisible window after the fact, so it cannot fall back to asking the way the first intent
  could. `onCreate` hands its parse and plan to the very first `handleIncomingIntent` call as a
  `FirstIntent`, so it does not re-parse the same intent and re-run routing against it a second
  time immediately afterwards; `onNewIntent`-delivered requests compute both fresh, with
  `canAsk = !silent`.

  The approval sheet (shown only for "ask", or for an approved caller whose routing did not
  resolve on the first intent) has an "always deny this app" link below the normal Approve/Decline
  buttons -- a deliberately secondary affordance so a permanent block needs its own action, not an
  accidental extra tap on Decline. It also renders `get_public_key`'s optional `permissions` extra
  (see `nip55/RequestedPermissions.kt`) as a summary line with a note that Heartwood's own
  `ClientPolicy` is the actual authority -- display only, Cambium does not pre-authorise anything
  from this list. An identity picker (`Spinner`, only shown once there is more than one pairing)
  defaults to the request's `current_user` match if it named one we have, else the caller's
  *existing* bound identity, else the first pairing. In practice a `current_user` match can never
  coexist with a *different* existing binding here -- this sheet only ever shows for an
  already-approved caller when their `current_user` named an identity we don't have (see
  `IntentGate.plan` above) -- but the picker does not rely on precedence alone to prevent a silent
  rebind: `identityRebindHint` (a calm one-line warning, "Currently bound to `<label>`") compares
  whatever ends up selected against `AppPermission.boundIdentityPubkeyHex` directly, via the
  picker's own `OnItemSelectedListener`, and shows whenever they differ -- covering a user
  manually moving the picker away from its default, not just the default itself. Approve binds the
  app to whichever identity is selected at tap time (`pairingStore.approve(packageName, chosen.signerPubkeyHex)`).

  `silentBackPressBlock`, a no-op `OnBackPressedCallback`, is enabled only for the two silent
  forwarding windows (`handle`, `handleDecryptZapEvent`, only when `silent`) and reset to disabled
  at the top of every `handleIncomingIntent` call. A stray back-press finishing the activity
  mid-request would not stop the underlying call -- it keeps running on `HeartwoodSession`'s
  worker regardless -- but `setResult`/`finish()` need a live activity to deliver the outcome to,
  so a lost activity means a silently lost result. The visible Approve/Decline sheet's back-press
  behaviour (same as Decline, Android's default) is unchanged, since the callback is never enabled
  on that path.

  The same result-delivery gap exists for a system-driven recreation, not just a stray tap: a
  config change (rotation, dark/light switch, locale, ...) mid-request would otherwise destroy and
  recreate the activity, cancelling `lifecycleScope` along with it. The manifest declares
  `android:configChanges` for this activity covering every change worth handling ourselves, so the
  instance -- and its in-flight coroutine -- survives instead; there is nothing here worth
  recreating for (the invisible path shows no UI, the visible path's progress overlay is not worth
  preserving pixel-perfect layout for).

  `handle` and `handleDecryptZapEvent` both funnel into `submitAndRespond` (progress/back-press
  toggle, `HeartwoodSession.withClient`, `Success`/`Failure` dispatch to `respondSuccess`/
  `showErrorAndReject`) instead of each repeating that tail -- `handleDecryptZapEvent` differs only
  in decoding the `anon` tag first and using `PrivateZap.decryptAndValidate`/`cacheableFor` as its
  operation and cache key.
- `nip55/SignerProvider.kt` -- exported content provider, the NIP-55 "silent" path. A live test
  showed Amethyst queries this provider for *every* operation once an app is approved, not just
  get_public_key, and can burst around ten concurrent queries while the user is typing (drafts
  plus decrypts). `SIGN_EVENT`, `NIP04_ENCRYPT`/`DECRYPT`, and `NIP44_ENCRYPT`/`DECRYPT` forward to
  `HeartwoodSession.trySilent` (admission-controlled, capped at 15s -- see
  `signer/SessionRegistry.kt`) for already-approved callers -- acceptable because these clients call `query()` from
  a background thread. `get_public_key` is still declared for discovery but answers `null` for anyone
  the user has not denied (a denied caller gets the terminal `rejected` even here): both Amber
  and Primal force login through the visible intent rather than the silent path.
  `DECRYPT_ZAP_EVENT` decodes the DIP-03 "private zap" `anon` tag locally (see `nip57/PrivateZap.kt`
  below) and forwards the result as an ordinary nip04_decrypt; a public zap (no `anon` tag) or a
  malformed one answers `rejected` immediately, no relay round trip. `PING` answers directly for an
  approved, paired caller.

  `SIGN_EVENT` declines NIP-37 draft events (kind 31234) immediately, without forwarding or
  joining the queue: Amethyst auto-saves a draft roughly every 2s while typing, which floods a
  hardware round trip and buries real requests behind it. An explicit policy refusal from
  Heartwood (error text containing "unauthorised"/"unauthorized"/"not allowed"/"refused"/"denied")
  or a deterministic decrypt failure (see `DecryptCache.kt`'s `isDeterministicDecryptFailure`, also
  used for an invalid decrypted zap -- see below) answers a `rejected` cursor rather than `null`,
  so a client stops re-escalating a blocked or unrecoverable request to the visible flow every
  couple of seconds; that outcome-to-cursor mapping is `ProviderGate.answerFor`, pure and
  JVM-tested. All three are answered with a distinct `rejected` cursor column that clients
  should treat as terminal (no intent fallback). Queue pressure, timeouts, an open AUTH circuit and
  other technical failures for an already-approved caller answer a distinct terminal unavailable
  row, also with no intent fallback; this contains a relay burst instead of turning it into popup
  amplification. Only requests that cannot be answered silently before forwarding -- an
  unapproved caller, unresolved identity, or missing argument -- return `null` so the client can
  use the visible intent flow. `NIP04_DECRYPT`/`NIP44_DECRYPT` results, and
  `DECRYPT_ZAP_EVENT`'s under its own `CacheableDecrypt.Method.ZAP` namespace, are cached by
  `HeartwoodSession` before admission control -- see `signer/SessionRegistry.kt`. Exact kind-22242 AUTH events
  coalesce and cache briefly; distinct challenges use the AUTH admission limit, no-retry policy and
  60-second transport circuit documented there. Repetitive AUTH-unavailable logs are aggregated per
  calling app rather than emitted for every challenge. The caller is always taken from
  `getCallingPackage`, never from query arguments. Diagnostic logging (tag `CambiumProvider`) covers
  every refusal path and timing for each forward, added during live-device debugging and kept
  deliberately.

  A caller with a *remembered denial* gets `rejected` immediately, for every authority, without
  ever resolving a pairing or touching the queue -- distinct from a caller with no remembered
  choice yet (`null`, "try the intent", where they see the approval sheet). `resolveCaller`/
  `withApprovedCaller` centralise this tri-state check (the table itself is
  `ProviderGate.resolveCaller`, pure and JVM-tested) so every `query*` method gets it uniformly,
  and now also carry the caller's bound identity (`AppPermission.boundIdentityPubkeyHex`) through
  to `requirePairing`, which resolves it against `projection`'s `current_user` (index 2) via
  `IdentityRouting.resolve` -- same precedence as the intent path. A `current_user` naming an
  identity we don't have, or nothing resolving at all (more than one pairing, no `current_user`, no
  binding -- should not normally happen for an approved caller, since approving always binds),
  both answer `null` here: there is no way to ask which identity was meant from the silent path, so
  it defers to the intent rather than guessing.
- `nip55/RequestedPermissions.kt` -- pure Kotlin parser for `get_public_key`'s optional
  `permissions` extra (a JSON array of `{ "type": ..., "kind": ... }`) into a display summary for
  the first-approval sheet. Cambium does not pre-authorise anything from this list; it is shown so
  the user knows what was asked for, with a note that Heartwood's `ClientPolicy` remains the actual
  authority.
- `nip57/Bech32.kt` -- pure Kotlin BIP-173 bech32 encode/decode, deliberately without the spec's
  90-character length recommendation (which exists for Bitcoin-address readability, not
  cryptographic reasons) -- DIP-03's private-zap `anon` tag payload routinely exceeds it. Tested
  against the real bech32 strings in DIP-03's own worked example, not just round-tripped against
  its own `encode()`. `convertBits` writes into a pre-sized `ByteArray` by index (the output length
  is exactly computable from the input size up front) rather than a boxed `MutableList<Byte>`,
  since it runs on the binder thread inside `decrypt_zap_event` query bursts.
- `nip57/PrivateZap.kt` -- decodes DIP-03's "private zap" `anon` tag (a de facto convention, not in
  the core NIP-57 spec, which explicitly defers zap privacy to "future work") into a plain
  nip04_decrypt call, and validates the decrypted plaintext is a kind 9733 event. Pure Kotlin (uses
  `kotlinx.serialization.json`, already a dependency, rather than `org.json`, to stay consistent
  with the rest of the JVM-testable modules and avoid depending on AGP's unit-test Android stubs
  behaving like the real implementation). **Sender**-side private-zap decoding (recognising your
  own anonymous zaps by regenerating the ephemeral key via `sha256(privkey + noteId + createdAt)`)
  is a known, permanent limitation, not a gap to close later: it needs the raw private key fed
  directly into a hash function, which NIP-46 remote signing has no operation for and Heartwood
  will never expose. Only the recipient path is implemented.

  `decryptAndValidate(client, forward)` (the nip04_decrypt call plus the kind-9733 check,
  synthesising a failure with `INVALID_PRIVATE_ZAP_MESSAGE` when it is not one) and
  `cacheableFor(forward)` (the `CacheableDecrypt.Method.ZAP` key, built from the anon tag's own
  value) are the single shared home for that pair of operations -- `SignerActivity.handleDecryptZapEvent`
  and `SignerProvider.queryDecryptZapEvent` both call these two instead of each duplicating the
  block. They reference `HeartwoodClient`/`HeartwoodResult`/`HeartwoodError`/`CacheableDecrypt`
  from `signer`, but those are plain Kotlin types with nothing Android or rust-nostr in their own
  signatures, so this file's JVM-testability is unaffected.

  `decodeAnonTag` locates the `anon` tag entry first, then extracts its second element in its own
  `runCatching` mapped to `MalformedAnon` -- kept separate from the tag *lookup* itself (which
  falls back to `NoAnonTag`, "ordinary public zap") specifically so a found `anon` tag whose value
  isn't a JSON string (adversarial or corrupt input, e.g. a nested array) is reported as malformed
  rather than misclassified as "no anon tag at all".
- `nip55/EventJson.kt` -- tiny shared helpers (`extractEventKind`, `extractEventSignatureHex`) used
  by both `SignerActivity` (approval sheet, legacy `signature` extra) and `SignerProvider` (the
  `signature` cursor column for forwarded `SIGN_EVENT`). kotlinx.serialization rather than
  `org.json`, for the same reason as `nip57/PrivateZap.kt` -- `org.json` is a non-functional stub
  on the host JVM -- so this stays genuinely JVM-tested, including against adversarial event JSON.
  `normaliseUnsignedEvent` also supplies a missing `pubkey` from the exact NIP-46 session identity,
  plus Amber-compatible `created_at`/`tags` defaults, before rust-nostr parses a `sign_event`;
  NIP-55's own web example contains only `kind` and `content`.
- `pairing/QrPairingScan.kt` -- pure Kotlin (no Android, no zxing), same JVM-testable pattern as
  `BunkerUri.kt`: turns a raw scan result string into `Accepted`/`Rejected`/`Cancelled`. `null`
  (zxing's cancelled-scan result) maps to `Cancelled` (no error shown); a `nostrconnect://` link
  gets a distinct rejection message, since that is the client-initiated direction Sapwood's
  bunker-URI QR never produces and Cambium never consumes.
- `MainActivity.kt` -- pairing status screen: scan a QR (via `zxing-android-embedded`'s
  `ScanContract`/`ScanOptions` ActivityResult API -- QR-only, no beep, orientation locked, prompt
  in our tone) or paste the bunker URI text, with an optional label field, to pair a signer. A
  successful scan pairs immediately (fills the field and calls the same `connectAndSave` path as
  pressing Pair, so it is one tap total). The pairing form stays visible regardless of how many
  signers are already paired -- `connectAndSave` calls `PairingStore.addPairing`, which appends (or
  upserts, on a re-pair of the same identity) rather than overwriting a single slot -- so a second,
  third, ... signer is added the exact same way as the first. `CAMERA` is a runtime permission
  requested only on the Scan QR tap; denial shows a static inline hint that pasting still works and
  is never re-prompted automatically -- the system's own permission dialog already refuses to
  reappear after a user denies twice, so there is no custom "don't ask again" tracking needed on
  top of that. The library's own `CaptureActivity` is pulled in entirely via manifest merger (not
  exported -- it declares no intent filter, so it defaults closed) and is pure Java
  (`com.google.zxing:core`), no Google Play services, matching the GrapheneOS target.

  `renderPairingsList` shows one `item_pairing.xml` row per pairing (label or truncated npub,
  npub, relays), each with its own confirm-gated unpair (`PairingStore.removePairing` +
  `HeartwoodSession.shutdown(signerPubkeyHex)`, and `HeartwoodKeepAliveService.stop` too if that
  was the last remaining pairing -- the service's own ping loop already stops itself once it next
  finds `pairings()` empty, but not stopping it here immediately would leave a "keeping your
  signer warm" notification showing for up to a full ping interval with nothing left to keep
  warm); a separate "Unpair all" action (`PairingStore.clearAll` + `HeartwoodSession.shutdownAll`,
  which already stops the service unconditionally) is a full reset, confirmed with its own dialog,
  for when the user wants to start over rather than remove signers one at a time. The
  paired-signers section, the keep-alive toggle, and the connected-apps list are all hidden
  together on a fresh install (`pairings.isEmpty()`) -- there is nothing to show but the pairing
  form. Also hosts the "Keep connection warm" toggle -- see `service/HeartwoodKeepAliveService.kt`
  -- requesting `POST_NOTIFICATIONS` on API 33+ only when the toggle is switched on, with the same
  permanent-decline-shows-a-static-hint pattern as the camera permission; and a connected-apps list
  (package, state, a "Forget" action that calls `PairingStore.forget` -- back to "ask") built from
  `PairingStore.allPermissions()`, one `item_connected_app.xml` row inflated per entry rather than
  a `RecyclerView`, since the list is realistically tiny (a handful of paired Nostr clients). An
  approved row also shows which paired identity it is bound to
  (`AppPermission.boundIdentityPubkeyHex` resolved back to a `Pairing` and its `displayLabel()`).
  `render()` (called from both `onCreate` and `onResume`) force-hides the stale
  notification-permission hint whenever `hasNotificationPermission()` is now true -- the in-app
  denial path is the only thing that turns the hint on, so nothing previously cleared it again if
  the user instead granted the permission from system Settings and returned via `onResume`.
- `AndroidExtensions.kt` -- `PackageManager.displayNameFor(packageName)`, the app-label lookup
  (falls back to the raw package string on any failure) shared by `SignerActivity`'s approval sheet
  and `MainActivity`'s connected-apps list.
- `HexUtils.kt` -- pure Kotlin (no Android): `ByteArray.toHex()`, lowercase hex encoding, shared by
  `IdentityRouting`'s `current_user` normalisation and `DecryptCache`'s cache key rather than each
  keeping its own copy of the same encoding -- both on hot paths (a burst of silent-path queries;
  every cache lookup), so this writes into a `CharArray` via a lookup table instead of
  `"%02x".format(...)`: `String.format`/`Formatter` parses the format string and boxes every byte
  on each call, real overhead on a path called this often.
- `log/ActivityLog.kt` -- the on-phone activity log's pure-Kotlin core: `ActivityLogEntry`
  (timestamp, calling package, NIP-55 method, event kind -- `sign_event` only, never any other
  method's payload -- identity display label, outcome) and `ActivityLog`, the capped append/rotate
  logic (`MAX_ENTRIES` 500, oldest dropped first) plus `outcomeFor`, which classifies a
  `HeartwoodOutcome` into `SIGNED`/`ANSWERED_FROM_CACHE`/`REJECTED_POLICY`/`FAILED` (`REJECTED_USER`
  is set directly by the two callers below, for a Cambium-level user decision rather than anything
  Heartwood answered). **Metadata only, deliberately**: never a payload, plaintext, ciphertext or
  event body -- the point is reassurance/transparency ("what has Cambium done on my behalf"), not
  an audit trail of what was actually signed, which Cambium cannot see anyway. References
  `HeartwoodOutcome`/`HeartwoodResult`/`isPolicyRefusal` from `signer`, but those have nothing
  Android or rust-nostr in their own signatures (same reasoning as `nip57/PrivateZap.kt`'s
  dependency on `signer`), so this file stays JVM-testable.
- `log/ActivityLogStore.kt` -- persists the log as a small JSON file in `filesDir` (metadata only,
  nothing here needs Keystore encryption) and the enabled toggle in its own tiny plain
  `SharedPreferences`, independent of `PairingStore` -- a diagnostic feature, not pairing state.
  Defaults to **on** (opt-out): the log exists to reassure, so it should work without first being
  found and switched on. `append` no-ops entirely, without touching the writer queue, when disabled.

  A **process-wide singleton** (`ActivityLogStore.getInstance(context)`, private constructor), not
  a plain constructor call: `SignerActivity`, `SignerProvider` and `ActivityLogActivity` each need
  to write to the same underlying file, and an earlier version that let each construct its own
  instance guarded reads/writes with `@Synchronized`, which only serialises calls against *one*
  instance's own monitor, not across several instances racing on the same file. All file access now
  goes through exactly one dedicated writer coroutine, on its own single-thread dispatcher, fed by
  an unbounded `Channel` -- the same single-worker-plus-inbox shape `HeartwoodSession.Session`
  already uses, for the same reason: one consumer, one thread, nothing to race. `append` is
  fire-and-forget: `Channel.trySend` on an unbounded channel never suspends and never fails, so it
  enqueues and returns immediately without blocking the caller's thread on file I/O --
  `SignerProvider`'s binder thread in particular, where blocking would undercut a `DecryptCache`
  hit's whole point of answering without a round trip (see `SignerProvider`'s own class doc for the
  matching cache-hit-skip). `entries`/`clear` still block their caller briefly (a request/response
  round trip through the same channel via `CompletableDeferred`) -- both are rare, user-initiated
  calls from `ActivityLogActivity`, where blocking until the effect is actually visible is the
  wanted behaviour, and routing them through the channel too (rather than reading the file
  directly) keeps them correctly ordered relative to any in-flight appends.
- `log/ActivityLogActivity.kt` -- read-only log screen (newest first, monospace), reached from a
  button in `MainActivity`'s paired section. Off-toggle and a confirm-gated Clear action. One
  `item_activity_log_entry.xml` row inflated per entry rather than a `RecyclerView`, same trade-off
  `MainActivity`'s connected-apps list already makes at a smaller scale -- an occasionally-opened
  diagnostic screen, not a live feed.

  `SignerActivity` and `SignerProvider` both call `ActivityLogStore.append` only at points that
  reached an actual decision about the paired identity or an explicit user choice -- not at every
  possible termination point. Deliberately unlogged: a malformed/unparsable intent, "nothing paired
  at all", `decrypt_zap_event`'s local "not a decryptable private zap" outcomes (an ordinary public
  zap is the routine case there, not an error), `SignerProvider`'s NIP-37 draft decline, and any
  provider request that defers to the intent (`null`) before forwarding -- an unapproved caller,
  an unresolved identity or a missing argument -- since the intent path logs its own outcome once
  the request actually concludes, so logging both would double-count what the user experienced as
  one request. A technical failure of an approved caller's silent request is not retried via the
  intent path: it answers the terminal unavailable row (see `ProviderGate.answerFor`). `forward()`
  logs a `FAILED` entry for a Heartwood failure that is neither a policy refusal nor a
  deterministic decrypt failure, but not for queue pressure, an open AUTH circuit or a timeout
  (`trySilent` returning `null`), which return the unavailable row before any log call.
  `SignerProvider.forward` additionally skips logging a `HeartwoodOutcome.Cached` hit
  specifically (`logActivityUnlessCached`): a cache hit on the silent path can repeat many times a
  second during a burst (Amethyst re-requesting the same decrypt while the user types), which would
  be pure noise against the cap and needless work on the exact hot path the cache exists to keep
  fast. `SignerActivity`'s intent-path logging is unaffected -- it is a one-off, user-visible flow,
  not a background burst, so `SIGNED` vs `ANSWERED_FROM_CACHE` stays meaningful signal there. This
  keeps the capped 500-entry log meaningful signal (what was actually asked, approved, denied or
  failed) rather than routine background noise from Amethyst's constant drafts/pings/re-queries on
  the silent path.
- `applock/AppLock.kt` -- pure Kotlin: whether a fresh authentication is needed right now, given
  when Cambium was last unlocked (`null` means never, this install) and a grace window
  (`GRACE_WINDOW_MILLIS`, ~1 minute). The grace window exists so a rotation or a quick switch to
  another app and back does not re-prompt -- only walking away for longer does.
- `applock/AppLockStore.kt` -- the toggle and the last-authenticated timestamp in their own small
  plain `SharedPreferences` (a boolean and a timestamp, nothing worth Keystore encryption),
  independent of `PairingStore` -- a device-local UI gate, not pairing state. Off by default
  (opt-in, unlike the activity log's opt-out default): this changes what the user has to do to
  open the app at all. One shared timestamp, not one per activity -- `MainActivity` and
  `SignerActivity` each construct their own `AppLockStore`, backed by the same preferences file, so
  authenticating from either covers the other within the same grace window.
- `applock/AppLockPrompt.kt` -- thin wrapper over `androidx.biometric`'s `BiometricPrompt`/
  `BiometricManager`, `BIOMETRIC_STRONG or DEVICE_CREDENTIAL` (never a weak/convenience biometric
  alone; never `setNegativeButtonText`, which androidx.biometric forbids combining with
  `DEVICE_CREDENTIAL`). `requiresAuthenticationNow(context, store)` is the one true "should we gate
  right now" check, combining three things: the toggle (`AppLockStore.isEnabled`), `canAuthenticate`
  (whether the device still has anything enrolled), and `AppLock`'s grace window. `canAuthenticate`
  being part of that combination, not just of what enables the toggle, is deliberate and load-bearing:
  if the toggle was left on and the device later loses its screen lock entirely, gating must fail
  open rather than lock the user out of their own app with no way to ever pass a prompt that can no
  longer be shown.

  Gates exactly two human-interactive actions, both behind `MainActivity`/`SignerActivity`'s own
  `requireUnlockedThen`/equivalent: `MainActivity` itself on every `onResume` (a locked-state screen
  replaces its content entirely, auto-triggering the prompt, with a manual "Unlock" retry button
  for when the prompt is dismissed or fails), and `SignerActivity`'s approval sheet's Approve and
  "always deny" actions specifically -- not Decline (refusing needs no proof of presence), and
  never the silent forwarding path in `handle`/`submitAndRespond` or any part of `SignerProvider`
  at all: background signing for an already-approved caller must keep working with the phone
  locked, since that is precisely the point of Cambium existing as a background NIP-46 proxy.
- `service/HeartwoodKeepAliveService.kt` -- optional, off-by-default foreground service that keeps
  the process (and so `HeartwoodSession`'s warm `NostrConnect`) alive between requests, closing the
  previously-tracked "only warm while the process happens to be running" gap. The service also runs
  whenever any board is set up for phone unlock, whatever the toggle says, to keep the lock listener
  alive; the pings below, and so the gone-quiet alert, happen only with the toggle on and at least
  one pairing (`startPingLoop`'s `pinging`). Pings Heartwood every
  8 minutes via `HeartwoodSession.withClient(pairing, MAINTENANCE) { it.ping() }` -- an
  authenticated NIP-46 round trip. The SDK's `getPublicKey` can be cached, so it is not evidence
  of current contact. `HeartwoodClient` uses the SDK's lower-level client for `ping` and
  `switch_relays`, since `NostrConnect` has no direct bindings for these methods. MAINTENANCE is
  admitted only into an empty worker, so a slow or unreachable Heartwood never lets a ping inflate
  queue depth and shed a real Amethyst burst into visible popups; a busy worker answers `Busy` at
  once, which means the session is demonstrably warm anyway. It was `trySilent` until phone unlock
  needed the gone-quiet alert: `trySilent` answers `null` for both "busy" and "no answer in time",
  and an unreachable signer is precisely the case the alert has to see. `targetSdk` 35 requires
  an explicit `foregroundServiceType`; there is no built-in type for "hold a NIP-46 connection
  open", so this follows Amber's own `ConnectivityService` (verified against its actual source,
  `greenart7c3/Amber` `service/ConnectivityService.kt` and manifest): `specialUse`, declared in the
  manifest with a `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` description and passed explicitly to
  `ServiceCompat.startForeground` on API 34+, where the type argument became mandatory. Low-
  importance, non-badged notification channel; the toggle and its state live in `PairingStore`
  (`isKeepAliveEnabled`/`setKeepAliveEnabled`), not the service, so `MainActivity` and
  `service/BootReceiver.kt` agree on state without talking to each other directly.
- `service/BootReceiver.kt` -- restarts `HeartwoodKeepAliveService` after a reboot, gated on both
  the toggle and still being paired, or on any board being set up for phone unlock (the service
  runs for those regardless of the toggle). Uses `goAsync()` and does the `PairingStore` read (a
  synchronous Keystore-backed EncryptedSharedPreferences init) and the service start on
  `Dispatchers.IO`, not the calling thread -- `BOOT_COMPLETED` delivery is the worst possible
  window to block the main thread, with every other receiver and the rest of the boot sequence
  contending for it too.
- `unlock/` -- phone unlock for a Heartwood that restarted locked (design:
  heartwood-esp32 `docs/specs/2026-09-24-phone-unlock-design.md`, private). Pure Kotlin and
  JVM-tested: `PhoneUnlock.kt` (K = HKDF(S), the per-boot hint, opening the sealed lock message with
  `ChaCha20.kt` + HMAC-SHA256, the delivery plaintext, and `judge`, the prompt rule) held to the
  firmware's own vectors (`src/test/resources/phone-unlock-v1.json`, copied from heartwood-esp32
  `common/tests/fixtures/`; regenerate only with a deliberate format bump there). Kind 24135 also
  carries a relay-update variant -- identical construction to a lock announcement, only the sealed
  `t` differs (`"relays"` instead of `"locked"`), sent whenever the board's own relay list changes
  outside of a restart; `phone-unlock-v1-relays.json` (also copied from heartwood-esp32) is its
  vector. `judge` returns `NOT_LOCKED` for it unconditionally (checked before staleness/replay/
  duplicate), so it never raises a prompt; `LockMatcher.withRelaysFrom` follows its relay list the
  same as a lock announcement's, regardless of verdict.
  `Enrolment.kt` (the `heartwood-unlock:enrol?...` code Cambium shows, and the kind-24137 hand-off,
  whose content is the board's enrolment answer passed through); `LockMatcher.kt` (matching one
  announcement against every enrolled board, relay-list following, and `Reachability`, the
  "gone quiet" rule); `RelayGate.kt` (`RelayJitter`, a uniform 30 s-10 min draw from a
  `SecureRandom` by default, and `RelayGate`, which withholds a relay a message just taught Cambium
  about until that jitter elapses -- a relay Cambium already knows, from pairing/enrolment/a prior
  session, is trusted immediately with no delay; both take their randomness/jitter as constructor
  parameters so `RelayGateTest`/`RelayJitterTest` run entirely on `kotlinx.coroutines.test`'s
  virtual time rather than real minutes). Android-side: `SlotSecretVault.kt` (per-board Keystore AES
  key, per-use authentication by strong biometric or, on API 30+, the device credential (the owner's
  GrapheneOS phone has no biometrics, deliberately), invalidated on biometric enrolment change,
  StrongBox when present),
  `UnlockStore.kt` (enrolments and ping records in their own EncryptedSharedPreferences, `commit()`
  writes), `UnlockCoordinator.kt` (process-wide listener owner: current requests as a `StateFlow`,
  sent deliveries, "still locked" detection from a same-boot repeat 25 s after answering; owns the
  `RelayGate` -- a board's relays are trusted the first time its id is seen this process, a relay a
  running board later teaches it about while passively listening goes through `RelayGate.learn`,
  and `forget` prunes a forgotten board's relays out of the ready set, unless another remaining
  board still needs one of them. `deliver` -- an owner-tapped, genuine unlock -- trusts its own lock
  message's relays outright (`relayGate.trust`) before calling `sync`, rather than routing them
  through `learn`'s jitter: the owner's tap already exposes the timing, so there is nothing left to
  protect by delaying, and this is exactly the case the relay-update message exists for (the board
  restarted locked on a relay it only announced less than a jitter ago; without this, the delivery
  would go to the board's *old* relays, where it is no longer listening, until the jitter finally
  elapsed). Guarded on `t == "locked"` even though `judge` already guarantees a relay-update can
  never produce a `PROMPT`. `sync` itself blocks until `RelayWatch.locks` has tried to connect
  (`waitForConnection`, ~10 s), so by the time `deliver` reaches `RelayWatch.publish` the newly
  trusted relay is normally already in its `added` set; `publish`'s fallback to whatever is
  already connected only matters if that connection attempt itself failed, and is left as-is
  deliberately -- retrying or waiting longer there has no better chance of reaching an unreachable
  relay and would only slow down every other delivery too),
  `UnlockNotifications.kt`, `UnlockActivity.kt` (always acts on the board's *current* request, not
  the notification's) and `UnlockEnrolActivity.kt` (enrolment key in memory only; `configChanges`
  so a rotation cannot lose it; see the enrol-invite paragraph below for its primary scan flow).

  Metadata rules the code must keep (design section 6): the lock subscription has no filter but
  the kind; the relay client has no signer (no NIP-42 answer with a stable key); every delivery is
  from a fresh key; nothing pings the board because of a lock message (the gone-quiet alert uses
  only the keep-alive's scheduled pings); a relay Cambium has never spoken to before does not see
  its first connection from this phone land at the same moment the board's broadcast changed
  (`RelayGate`'s jitter).

  Enrol-invite (spec v1): Sapwood shows an invite QR, this phone scans it, reversing the earlier
  phone-shows-a-QR direction (kept as `UnlockEnrolActivity`'s secondary "Show a code instead").
  `InviteUri.kt` parses `heartwood-unlock:invite?v=1&k=...&r=...&x=...&relay=...` as strictly as
  `EnrolmentCode.parse` (single-valued fields refuse a repeat, `x` must be in the future and no
  more than an hour ahead, every relay is `wss://` or `ws://localhost` for a test bench,
  deduplicated). `EnrolInviteScan.kt` is `pairing/QrPairingScan.kt`'s reverse-direction sibling: a
  `bunker://`/`nostrconnect://` link or another phone's own `heartwood-unlock:enrol?...` code both
  get a distinct wrong-direction message, since both are the opposite direction from an invite.
  `InviteReply.kt` is deliberately thin: `InviteReplyBuilder.tags(invite)` is the reply event's
  exactly-two tags (`h`/`expiration`), pure Kotlin, nothing cryptographic -- production
  (`signer/UnlockRelay.kt`'s `inviteReplyEvent`, below) and `EnrolInviteVectorTest` both call this
  one function rather than keeping two copies of the shape that could drift apart. All the actual
  cryptography for the reply -- the fresh throwaway key, NIP-44 v2 encrypting
  `EnrolmentCode.encode()` to the invite's `inv` key, signing -- runs entirely through rust-nostr in
  production, the same as `deliveryEvent` below; nothing hand-rolled reaches `app/src/main`.

  The shared Sapwood/Cambium test vector (`test/fixtures/enrol-invite-v1.json` in Sapwood, copied
  byte-for-byte into `src/test/resources/enrol-invite-v1.json` here) still has to be checked byte
  for byte on the host JVM, where rust-nostr's native code cannot load at all (see
  `pairing/BunkerUri.kt`'s class doc) and its Kotlin bindings expose no way to pin the NIP-44 nonce
  regardless. `EnrolInviteVectorTest` holds it to `InviteReplyBuilder.tags` for the tag values, and
  to a **test-only** reference NIP-44 v2 (`src/test/kotlin/.../Nip44.kt`) and just enough secp256k1
  (`Secp256k1.kt`, naive affine double-and-add, no attempt at constant time or speed) for the
  content: decrypting the vector's content to its plaintext, and, given its fixed throwaway secret
  and nonce, reproducing its exact ciphertext. Both files live under `app/src/test`, are never
  reachable from `app/src/main`, and exist purely to check the wire format independently of
  rust-nostr -- production never uses them.
- `signer/UnlockRelay.kt` -- the rust-nostr half of phone unlock: throwaway-key delivery events,
  opening the enrolment hand-off (NIP-44), building and signing an enrol-invite reply
  (`inviteReplyEvent`: `Keys.generate()`, `nip44Encrypt` with a random nonce, `InviteReplyBuilder.
  tags` turned into real `Tag`s, `signWithKeys` -- see above), and `RelayWatch`, one signer-less
  `Client` per purpose (the unfiltered 24135 listener; the enrolment screen's rendezvous
  subscription, now also used to publish the invite reply). Native calls follow
  `RustNostrHeartwoodClient`'s rule: `NonCancellable` on IO, and the notification loop is ended by
  `shutdown()`, never by cancelling the coroutine inside it.

## Conventions

- British English in all prose, comments, and UI copy. No exclamation marks; calm, factual tone.
- Kotlin only, coroutines for async work. No Google Play services, no Firebase, no analytics.
- ESM/TypeScript conventions from the wider workspace do not apply here (this is a Kotlin/Gradle
  project) -- Gradle version catalogue (`gradle/libs.versions.toml`) is the source of truth for
  dependency versions.
- Git commits: `type: description` format (e.g. `feat:`, `fix:`, `refactor:`, `docs:`). No
  `Co-Authored-By` lines.

## Approval, diagnostics and connection controls

- `pairing/AppPermission.kt` supplies method/kind scopes and ONCE/HOUR/DAY/ALWAYS approval
  lifetimes. Null scope/expiry preserve old stored consent. Timed grants expire at both gates;
  clock rollback before a timed grant fails closed. ONCE never writes permission state. Public
  identity discovery remains available for an approved binding; PING stays local. Denial is
  still permanent and identity-agnostic; Decline only skips the current request.
- PairingStore mutations use one process-wide lock. Approval sheets use `approveIfSheetCurrent`
  to compare the displayed permission and connection before writing authority. A newer denial,
  scope or binding always wins. Management duration edits compare the exact old permission, while
  confirmed rebind preserves scope and expiry. `updatePairingRelays` compares the entire expected
  connection (ignoring a label-only rename), so removal or re-pairing wins over an old response.
  Relay changes await a successful encrypted-preferences commit before changing transport; failed
  commits restore the prior in-memory value and leave forwarding unavailable for that attempt.
- `nip55/RequestPresentation.kt` provides readable summaries and bounded, temporary details.
  Private/encrypted content stays hidden. None of these details enters the activity log.
- Logs retain bounded metadata and add safe failure categories/duration. `DiagnosticReport.kt`
  filters and exports an allowlist with report-local app/identity aliases. Sharing requires a
  review and explicit tap; there are no persistent export files or raw exception messages.
  Per-install salted opaque identity references keep filters stable across renames and distinguish
  duplicate labels. Legacy entries use explicitly labelled older groups; reports never export
  these references or their salt.
- `ConnectionHealth.kt` tracks last actual contact in memory. Explicit test/reconnect enter the
  same identity worker; reconnect never cancels active FFI work. `RelaySwitch.kt` validates bounded
  secure relay updates. SDK envelopes check kind/signature, signer, recipient and random request
  id; optional discovery is attempted at most hourly and unsupported methods preserve signing.
  Only the disposable pairing check sends the admission secret. Stored pairings, including legacy
  migrated entries, were saved after that successful check; registry connections resume with the
  same authorised client key and omit the secret after restart, reconnect and relay migration.
- Explicit NIP-55 SINGLE_TOP + CLEAR_TOP batches queue up to 32 native requests and return ordered
  `results`. Unattributable reused intents need visible one-shot consent; they cannot borrow the
  initial caller's approval. API 35's current caller must match the result recipient when known.
  A denied result recipient cannot obtain answers through an unattributed one-shot request.
  Website requests never join native batches. Non-batch reuse cannot replace pending work.

## Known limits
- `decrypt_zap_event` only implements the recipient path (decoding a private zap sent *to* the
  paired identity). The sender path -- recognising your own anonymous zaps by regenerating the
  ephemeral key -- needs the raw private key hashed directly, which is permanently impossible over
  NIP-46 (see `nip57/PrivateZap.kt`'s class doc), not a gap that will be closed later. The
  decrypted plaintext is checked for `"kind": 9733` but its signature is not verified.
- The decrypt cache (`DecryptCache`) has no eviction on staleness beyond LRU size -- there is no
  defence against a cached plaintext outliving its usefulness if the counterparty rotates keys.
  (Partitioning per pairing, along with the rest of the session invariants -- per-identity
  shedding, single-worker connection reuse, callers unable to cancel in-flight work -- *is* now
  unit-tested: `SessionRegistry` takes its NIP-46 client via an injected factory, so
  `SessionRegistryTest` exercises all of it on the host JVM against a fake client.)
- All pairings share one Cambium client keypair (`PairingStore.ensureClientKeys`) rather than one
  per identity -- a deliberate simplification (Cambium presents one NIP-46 client identity to every
  bunker it talks to), not a limitation flagged as a gap to close, but worth knowing if a future
  design wants per-identity client key isolation.
- The legacy `get_relays` method is not offered. NIP-46 `switch_relays` changes transport
  endpoints, not the user's publishing/read relay list, so those lists must never be conflated.
- The NIP-37 draft-decline (kind 31234) is a hardcoded constant in `ProviderGate`, not a user
  setting. `SessionRegistry`'s total/background/AUTH queue depths (3/2/1), timeouts (15s silent,
  45s intent: past Heartwood's 30-second on-device approval window plus relay delivery, with
  rust-nostr's per-call bound at 40s on the session so the board's own answer reaches the caller
  first, while the connect handshake keeps a 20s probe so an unreachable board is still reported
  quickly),
  stale-session threshold (5 minutes), exact-AUTH cache TTL (60 seconds), AUTH circuit duration
  (60 seconds), and `DecryptCache`'s size (512 entries) are likewise hardcoded rather than
  configurable. The rate-limited shed and AUTH-unavailable log lines exist to gather real data
  without reproducing the client-side burst in logcat.
- **Leave dead relays out of a session (`RustNostrHeartwoodClient.reachable`)** -- rust-nostr's
  `NostrConnect` waits up to 10s for *every* relay to acknowledge *every* message, and a cold start
  sends four, so one paired relay that is down cost the first approval about 40s. `connect` pings all
  of them at once first and opens the session on those connected when the signer replies. Pick by the
  signer's reply, never by which relay connects first: the board may not be on the quickest one.
- The suspected root cause of the one observed process death (concurrent + cancelled rust-nostr
  calls corrupting native state) is a diagnosis from live-test symptoms, not a confirmed repro in
  a controlled setting -- the single-worker gate and `NonCancellable` wrapping address every
  mechanism that could produce it, but there is no automated test that reproduces the crash to
  verify the fix against.
