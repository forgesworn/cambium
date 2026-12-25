package dev.forgesworn.cambium.nip55

import dev.forgesworn.cambium.pairing.AppPermission
import dev.forgesworn.cambium.pairing.AppPermissionState
import dev.forgesworn.cambium.pairing.IdentityRouting
import dev.forgesworn.cambium.pairing.Pairing

/**
 * The pure decision table behind [SignerActivity]: what an incoming `nostrsigner:` intent should
 * do ([Plan]), and whether the window handling the *first* intent needs any decorations at all
 * ([silentFor]). Extracted from the activity so the look-ahead that picks the window theme and
 * the dispatch that later acts on the request consume one shared decision and can never disagree
 * -- and so the table is testable on the host JVM, which the activity itself is not (an Android
 * class whose imports reach rust-nostr). Pure Kotlin: no Android.
 */
object IntentGate {

    sealed interface Plan {
        /** Route to [pairing]: forward on HeartwoodSession's worker (or answer `get_public_key`
         * locally from the pairing record). */
        data class Forward(val pairing: Pairing) : Plan

        /** Show the Approve/Decline sheet -- only possible on a window that set up decorations,
         * see [plan]'s `canAsk`. */
        data object AskUser : Plan

        /** Reject outright, no Heartwood call; [reason] decides logging and the visible-path
         * not-paired toast. */
        data class Reject(val reason: RejectReason) : Plan
    }

    enum class RejectReason {
        /** Unrecognised `type`, or a required field missing -- [Nip55Request.from] returned null.
         * Deliberately unlogged (see `SignerActivity.logActivity`'s doc). */
        MALFORMED_REQUEST,

        /** Nothing paired at all. Unlogged; shows the not-paired toast on a visible window. */
        NOTHING_PAIRED,

        /** The caller has a remembered denial. Logged as `REJECTED_USER`. */
        DENIED_CALLER,

        /** An approved caller whose identity routing did not resolve -- or resolved to an
         * identity other than its bound one (see [IdentityRouting.isBoundIdentity]) -- on a
         * window that can no longer ask (see [plan]'s `canAsk`). Logged as `FAILED` -- rejecting
         * is safer than guessing an identity the request did not name, or silently signing as an
         * identity the approval never covered. */
        UNRESOLVED_IDENTITY,

        /** Expired, forgotten, or outside the remembered operation scope on a window that can
         * no longer show consent. No operation is submitted. */
        PERMISSION_REQUIRES_CONSENT,
    }

    /**
     * Decides what [parsed] should do for a caller with [permission] (null = no remembered
     * choice). Precedence mirrors what `SignerActivity.handleIncomingIntent` always did:
     * unparsable, then nothing-paired, then the remembered choice; an approved caller routes via
     * [IdentityRouting.resolve] and forwards only on a [IdentityRouting.Result.Resolved] that
     * matches its bound identity ([IdentityRouting.isBoundIdentity]) -- any other routing
     * outcome, including a `current_user` naming one of our *other* pairings, asks rather than
     * guesses (or silently signing as an identity the approval never covered).
     *
     * [canAsk] is true for the first intent of an activity instance, where the window's theme is
     * still decided by what this returns, and false for a later `onNewIntent`-delivered request
     * arriving on an already-invisible window -- there is no reliable way to grow a sheet's
     * decorations onto an invisible window after the fact, so an approved caller whose routing
     * does not resolve there is rejected instead.
     */
    fun plan(
        permission: AppPermission?,
        pairings: List<Pairing>,
        parsed: Nip55Request?,
        canAsk: Boolean,
        nowMillis: Long = System.currentTimeMillis(),
    ): Plan {
        if (parsed == null) return Plan.Reject(RejectReason.MALFORMED_REQUEST)
        if (pairings.isEmpty()) return Plan.Reject(RejectReason.NOTHING_PAIRED)
        if (permission == null || !permission.isActive(nowMillis)) {
            return if (canAsk) Plan.AskUser else Plan.Reject(RejectReason.PERMISSION_REQUIRES_CONSENT)
        }
        if (permission.state == AppPermissionState.APPROVED &&
            !permission.allows(parsed.permissionMethod(), parsed.permissionEventKind(), nowMillis)) {
            return if (canAsk) Plan.AskUser else Plan.Reject(RejectReason.PERMISSION_REQUIRES_CONSENT)
        }
        return when (permission.state) {
            AppPermissionState.DENIED -> Plan.Reject(RejectReason.DENIED_CALLER)
            AppPermissionState.APPROVED ->
                when (val routed = IdentityRouting.resolve(parsed.currentUser, permission.boundIdentityPubkeyHex, pairings)) {
                    // A Resolved that names an identity *other* than the caller's bound one is
                    // not honoured silently: the approval was granted for one specific identity,
                    // so a current_user pointing at another paired identity asks (or rejects on a
                    // window that can no longer ask) rather than signing as an identity the
                    // approval never covered. See IdentityRouting's class doc.
                    is IdentityRouting.Result.Resolved ->
                        if (IdentityRouting.isBoundIdentity(routed.pairing, permission.boundIdentityPubkeyHex)) {
                            Plan.Forward(routed.pairing)
                        } else {
                            if (canAsk) Plan.AskUser else Plan.Reject(RejectReason.UNRESOLVED_IDENTITY)
                        }
                    else -> if (canAsk) Plan.AskUser else Plan.Reject(RejectReason.UNRESOLVED_IDENTITY)
                }
        }
    }

    /** What to do with a website's request that arrives while the activity already holds one. */
    enum class LaterWebRequest {
        /** Show it in place of the one on screen, which nobody has answered. */
        REPLACE,

        /** The one on screen was approved and is with the signer: keep it, and say so. */
        STILL_ANSWERING,

        /** Leave what is there alone. */
        IGNORE,
    }

    /**
     * A website cannot withdraw a request, so one the user walked away from stays on screen. When
     * they go back and ask again it is the *newer* one they mean: approving the older would send
     * an answer the page has stopped waiting for. Any website may replace any other's: the callback
     * origin is only what a request says about itself, and asking from a second site after leaving
     * the first hits the same problem.
     *
     * Never replaced: a native app's request ([showingWebRequest] false), whose caller is owed a
     * result; anything on an invisible window; and an approved request, whose own result would then
     * close the newer one. An unreadable link ([parsed] null) must not dismiss a good request.
     */
    fun laterWebRequest(
        parsed: Nip55Request?,
        silent: Boolean,
        showingWebRequest: Boolean,
        waitingForApproval: Boolean,
    ): LaterWebRequest = when {
        parsed == null || silent || !showingWebRequest -> LaterWebRequest.IGNORE
        waitingForApproval -> LaterWebRequest.REPLACE
        else -> LaterWebRequest.STILL_ANSWERING
    }

    /**
     * Whether the first intent needs no window decorations at all -- decided once, before any
     * window setup (see `SignerActivity`'s class doc for why it cannot be re-evaluated later). A
     * caller with no remembered choice is never silent, even when [plan] already knows the
     * request will be rejected: first contact keeps the visible window, so a brand-new user's
     * pairing mistake gets the not-paired toast rather than a silent no-op.
     */
    fun silentFor(permission: AppPermission?, plan: Plan, nowMillis: Long = System.currentTimeMillis()): Boolean =
        permission?.isActive(nowMillis) == true && plan !is Plan.AskUser
}
