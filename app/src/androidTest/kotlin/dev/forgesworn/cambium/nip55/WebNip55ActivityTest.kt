package dev.forgesworn.cambium.nip55

import android.app.Activity
import android.app.Instrumentation
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.SystemClock
import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.forgesworn.cambium.R
import dev.forgesworn.cambium.pairing.BunkerUri
import dev.forgesworn.cambium.pairing.PairingStore
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WebNip55ActivityTest {
    private val fixturePubkey = "a".repeat(64)
    private lateinit var context: Context
    private lateinit var pairingStore: PairingStore
    private var addedFixturePairing = false

    @Before
    fun seedPairing() {
        context = ApplicationProvider.getApplicationContext()
        pairingStore = PairingStore(context)
        if (pairingStore.pairings().isEmpty()) {
            pairingStore.addPairing(
                BunkerUri(
                    signerPubkeyHex = fixturePubkey,
                    relays = listOf("wss://relay.example"),
                    secret = "device-test",
                ),
                label = "Device test signer",
            )
            addedFixturePairing = true
        }
    }

    @After
    fun removeFixturePairing() {
        if (addedFixturePairing) pairingStore.removePairing(fixturePubkey)
    }

    @Test
    fun regressRequestIsRenderedAsOneShotWebsiteApproval() {
        val unsignedEvent = """{"kind":27235,"created_at":1786615200,"tags":[["u","https://regress.atobitcoin.io/api/auth"],["method","POST"]],"content":""}"""
        val callback = "https://regress.atobitcoin.io/?signedEvent="
        val uri = "nostrsigner:${encode(unsignedEvent)}" +
            "?type=sign_event" +
            "&callbackUrl=${encode(callback)}" +
            "&returnType=event" +
            "&compressionType=none" +
            "&appName=Regress"
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri)).apply {
            setPackage(context.packageName)
        }

        ActivityScenario.launch<SignerActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals("Returns to", activity.findViewById<TextView>(R.id.callerLabel).text.toString())
                assertEquals("regress.atobitcoin.io", activity.findViewById<TextView>(R.id.appValue).text.toString())
                assertEquals("sign_event", activity.findViewById<TextView>(R.id.methodValue).text.toString())
                assertEquals("27235", activity.findViewById<TextView>(R.id.kindValue).text.toString())
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.webOneShotNote).visibility)
                assertNotEquals(View.VISIBLE, activity.findViewById<View>(R.id.denyAlwaysLink).visibility)
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.approveButton).visibility)
            }
        }
    }

    @Test
    fun aWebsiteAskingAgainReplacesTheRequestNobodyAnswered() {
        val first = answersOpenedAt("first.example")
        val second = answersOpenedAt("second.example")
        try {
            ActivityScenario.launch<SignerActivity>(publicKeyRequest("first.example")).use { scenario ->
                lateinit var launched: Intent
                scenario.onActivity {
                    launched = it.intent
                    assertEquals("first.example", it.shownHost())
                }
                context.startActivity(asABrowserWould(publicKeyRequest("second.example")))
                scenario.waitUntil("the second request is shown") { it.shownHost() == "second.example" }
                // Only once the hold is over, as a person would.
                scenario.waitUntil("Approve can be pressed") { it.approve().isEnabled }
                scenario.onActivity {
                    it.keepsTheSecondRequest(launched)
                    it.approve().performClick()
                }
                InstrumentationRegistry.getInstrumentation().waitForMonitorWithTimeout(second, 5_000)
                assertEquals(1, second.hits)
                assertEquals(0, first.hits)
            }
        } finally {
            InstrumentationRegistry.getInstrumentation().removeMonitor(first)
            InstrumentationRegistry.getInstrumentation().removeMonitor(second)
        }
    }

    @Test
    fun approveIsHeldForAMomentWhenTheRequestChangesUnderIt() {
        val answers = answersOpenedAt("second.example")
        try {
            ActivityScenario.launch<SignerActivity>(publicKeyRequest("first.example")).use { scenario ->
                scenario.onActivity { activity ->
                    val launched = activity.intent
                    assertTrue(activity.approve().isEnabled)
                    InstrumentationRegistry.getInstrumentation()
                        .callActivityOnNewIntent(activity, publicKeyRequest("second.example"))
                    assertEquals("second.example", activity.shownHost())
                    assertFalse(activity.approve().isEnabled)
                    // The tap that was meant for the first request.
                    activity.approve().performClick()
                    assertEquals(0, answers.hits)
                    assertFalse(activity.isFinishing)
                    activity.keepsTheSecondRequest(launched)
                }
                scenario.waitUntil("Approve can be pressed again") { it.approve().isEnabled }
            }
        } finally {
            InstrumentationRegistry.getInstrumentation().removeMonitor(answers)
        }
    }

    @Test
    fun anUnreadableLinkLeavesTheRequestOnScreen() {
        ActivityScenario.launch<SignerActivity>(publicKeyRequest("first.example")).use { scenario ->
            scenario.onActivity { activity ->
                val unreadable = webIntent("nostrsigner:?type=not_a_method&callbackUrl=${encode("https://second.example/?r=")}")
                InstrumentationRegistry.getInstrumentation().callActivityOnNewIntent(activity, unreadable)
                assertEquals("first.example", activity.shownHost())
                assertTrue(activity.approve().isEnabled)
                assertFalse(activity.isFinishing)
            }
        }
    }

    @Test
    fun aWebsiteNeverReplacesANativeAppsRequest() {
        val native = Intent(Intent.ACTION_VIEW, Uri.parse("nostrsigner:")).apply {
            setPackage(context.packageName)
            putExtra("type", "get_public_key")
        }
        ActivityScenario.launch<SignerActivity>(native).use { scenario ->
            scenario.onActivity { activity ->
                val shown = activity.shownHost()
                InstrumentationRegistry.getInstrumentation()
                    .callActivityOnNewIntent(activity, publicKeyRequest("second.example"))
                assertEquals(shown, activity.shownHost())
                assertNotEquals("second.example", activity.shownHost())
                assertFalse(activity.isFinishing)
            }
        }
    }

    /** Answered from the pairing record, so approving it needs no signer and no relay. */
    private fun publicKeyRequest(host: String) =
        webIntent("nostrsigner:?type=get_public_key&callbackUrl=${encode("https://$host/?r=")}")

    private fun webIntent(uri: String) = Intent(Intent.ACTION_VIEW, Uri.parse(uri)).apply {
        setPackage(context.packageName)
    }

    /** The flags Chromium starts another app with. SINGLE_TOP is not among them. */
    private fun asABrowserWould(intent: Intent) =
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)

    /** Counts answers sent to [host], and keeps them from opening a real browser. */
    private fun answersOpenedAt(host: String): Instrumentation.ActivityMonitor {
        val filter = IntentFilter(Intent.ACTION_VIEW).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            addDataScheme("https")
            addDataAuthority(host, null)
        }
        return InstrumentationRegistry.getInstrumentation()
            .addMonitor(filter, Instrumentation.ActivityResult(Activity.RESULT_OK, null), true)
    }

    private fun SignerActivity.shownHost() = findViewById<TextView>(R.id.appValue).text.toString()

    private fun SignerActivity.approve() = findViewById<View>(R.id.approveButton)

    /**
     * If Android recreates the activity it starts again from this intent, so it must be the newer
     * one. Then puts [launched] back: ActivityScenario follows an activity by the intent that
     * launched it, and could not close one whose intent has changed.
     */
    private fun SignerActivity.keepsTheSecondRequest(launched: Intent) {
        assertEquals(publicKeyRequest("second.example").data, intent.data)
        intent = launched
    }

    private fun ActivityScenario<SignerActivity>.waitUntil(what: String, check: (SignerActivity) -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + 5_000
        var met = false
        while (!met && SystemClock.elapsedRealtime() < deadline) {
            onActivity { met = check(it) }
            if (!met) SystemClock.sleep(50)
        }
        assertTrue("Never happened: $what", met)
    }

    private fun encode(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8.name())
}
