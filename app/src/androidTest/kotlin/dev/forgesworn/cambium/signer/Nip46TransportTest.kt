package dev.forgesworn.cambium.signer

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.forgesworn.cambium.pairing.BunkerUriParser
import dev.forgesworn.cambium.pairing.BunkerUriResult
import dev.forgesworn.cambium.pairing.Pairing
import dev.forgesworn.cambium.pairing.BunkerUri
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import rust.nostr.sdk.*
import java.io.BufferedInputStream
import java.io.Closeable
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Real rust-nostr sockets, signing and NIP-44 against an in-process loopback fixture. */
@RunWith(AndroidJUnit4::class)
class Nip46TransportTest {
    @Test fun sdkHandshakePingAndAuthenticatedRelaySwitchReachTheWire() = runBlocking {
        LocalSignerRelay().use { relay ->
            val clientKeys = Keys.generate()
            val bunker = BunkerUri(relay.signer.publicKey().toHex(), listOf(relay.url), null)
            // ws is permitted only by this test's injected parser; production remains wss-only.
            val client = RustNostrHeartwoodClient { bunker }
            try {
                assertTrue(client.connect(bunker.toUriString(), clientKeys.secretKey().toHex()) is HeartwoodResult.Success)
                assertEquals(HeartwoodResult.Success("pong"), client.ping())
                assertEquals(RelaySwitchResult.Updated(listOf("wss://new.example")), client.switchRelays())
                assertTrue(relay.methods.containsAll(listOf("connect", "get_public_key", "ping", "switch_relays")))
                // Optional method refusals leave the authenticated signing session usable.
                relay.unsupported = true
                assertEquals(RelaySwitchResult.Unsupported, client.switchRelays())
                val signed = client.signEvent("""{"kind":1,"content":"local fixture"}""")
                assertTrue(signed is HeartwoodResult.Success)
                val event = Event.fromJson((signed as HeartwoodResult.Success).value)
                assertTrue(event.verify())
                assertEquals(relay.signer.publicKey().toHex(), event.author().toHex())
            } finally { client.disconnect() }
        }
    }

    @Test fun admittedClientMigratesAcrossRelaysAndRestartsWithoutReplayingConsumedSecret() = runBlocking {
        val admission = Admission()
        LocalSignerRelay(admission).use { first ->
            LocalSignerRelay(admission).use { second ->
                first.relayProposal = listOf("wss://second.example")
                second.relayProposal = null
                val keys = Keys.generate()
                val initial = BunkerUri(admission.signer.publicKey().toHex(), listOf(first.url), admission.secret)
                // Mimic MainActivity: only the disposable initial client receives the admission token.
                val disposable = RustNostrHeartwoodClient { initial }
                try {
                    assertTrue(disposable.connect(initial.toUriString(), keys.secretKey().toHex()) is HeartwoodResult.Success)
                } finally { disposable.disconnect() }
                // Prove the fixture rejects the bug, not merely tolerates both connect forms.
                val replay = RustNostrHeartwoodClient { initial }
                try {
                    assertTrue(replay.connect(initial.toUriString(), keys.secretKey().toHex()) is HeartwoodResult.Failure)
                } finally { replay.disconnect() }

                var persisted = Pairing(initial.signerPubkeyHex, listOf("wss://first.example"), admission.secret,
                    keys.secretKey().toHex(), keys.publicKey().toHex())
                fun routedClient(): HeartwoodClient {
                    var transport: BunkerUri? = null
                    val native = RustNostrHeartwoodClient { transport }
                    return object : HeartwoodClient by native {
                        override suspend fun connect(bunkerUri: String, clientSecretKeyHex: String): HeartwoodResult<String> {
                            val requested = (BunkerUriParser.parse(bunkerUri) as BunkerUriResult.Valid).uri
                            // Preserve production wss validation and actual registry routing decisions;
                            // map only these test names to two real loopback SDK socket endpoints.
                            transport = requested.copy(relays = requested.relays.map {
                                when (it) {
                                    "wss://first.example" -> first.url
                                    "wss://second.example" -> second.url
                                    else -> error("Unexpected test relay")
                                }
                            })
                            return native.connect(transport!!.toUriString(), clientSecretKeyHex)
                        }
                    }
                }
                fun registry() = SessionRegistry(clientFactory = ::routedClient,
                    persistRelayUpdate = { expected, relays ->
                        assertEquals(persisted, expected)
                        persisted = expected.copy(relays = relays)
                        true
                    })
                val active = registry()
                try {
                    val signed = active.withClient(persisted) {
                        it.signEvent("""{"kind":1,"content":"after authenticated relay migration"}""")
                    }.result
                    assertTrue(signed is HeartwoodResult.Success)
                    assertTrue(Event.fromJson((signed as HeartwoodResult.Success).value).verify())
                    assertEquals(listOf("wss://second.example"), persisted.relays)
                    assertFalse(first.methods.contains("sign_event"))
                    assertTrue(second.methods.contains("sign_event"))
                    assertEquals(HeartwoodResult.Success("pong"), active.reconnect(persisted).result)
                } finally { active.shutdownAll() }
                // Persisted entries survive process death, including legacy entries with a token.
                val restarted = registry()
                try {
                    assertEquals(HeartwoodResult.Success("pong"), restarted.testConnection(persisted).result)
                } finally { restarted.shutdownAll() }
                assertEquals(listOf(admission.secret, admission.secret, ""), first.connectSecrets.toList())
                assertTrue(second.connectSecrets.size >= 3)
                assertTrue(second.connectSecrets.all { it.isEmpty() })
                assertEquals(admission.secret, persisted.secret)
            }
        }
    }

    /** rust-nostr waits up to ten seconds for every relay to acknowledge every message, and a cold
     * start sends several. One paired relay that never answers must not cost the first approval that. */
    @Test fun aRelayThatNeverAnswersDoesNotHoldUpTheFirstSigning() = runBlocking {
        LocalSignerRelay().use { live ->
            StalledRelay().use { stalled ->
                live.relayProposal = null
                val (result, millis) = coldSigning(live.signer, listOf(stalled.url, live.url))
                assertTrue("$result", result is HeartwoodResult.Success)
                assertTrue("The stalled relay was tried", stalled.connections.get() > 0)
                assertTrue("First signing took $millis ms", millis < 10_000L)
            }
        }
    }

    /** The relays a session uses are the ones the signer answers on, not simply the quickest. */
    @Test fun aSignerOnlyOnTheSlowerRelayStillSigns() = runBlocking {
        LocalSignerRelay().use { quick ->
            LocalSignerRelay().use { slow ->
                quick.answers = false
                slow.relayProposal = null
                slow.upgradeDelayMillis = 1_500L
                val (result, millis) = coldSigning(slow.signer, listOf(quick.url, slow.url))
                assertTrue("$result after $millis ms", result is HeartwoodResult.Success)
                assertTrue(slow.methods.contains("sign_event"))
            }
        }
    }

    /** What the owner waits through: a new session, from nothing to a verified signature. */
    private suspend fun coldSigning(signer: Keys, relays: List<String>): Pair<HeartwoodResult<String>, Long> {
        val keys = Keys.generate()
        val bunker = BunkerUri(signer.publicKey().toHex(), relays, null)
        val pairing = Pairing(bunker.signerPubkeyHex, relays, null, keys.secretKey().toHex(), keys.publicKey().toHex())
        val registry = SessionRegistry(clientFactory = { RustNostrHeartwoodClient { bunker } })
        try {
            val started = System.nanoTime()
            val result = registry.withClient(pairing) { it.signEvent("""{"kind":1,"content":"first after a quiet spell"}""") }.result
            val millis = (System.nanoTime() - started) / 1_000_000L
            if (result is HeartwoodResult.Success) assertTrue(Event.fromJson(result.value).verify())
            return result to millis
        } finally { registry.shutdownAll() }
    }

    /** Takes the connection and never says a word, like a relay behind a dead tunnel. */
    private class StalledRelay : Closeable {
        private val server = ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
        val url = "ws://127.0.0.1:${server.localPort}"
        val connections = java.util.concurrent.atomic.AtomicInteger()
        private val sockets = CopyOnWriteArrayList<Socket>()
        private val acceptor = kotlin.concurrent.thread(isDaemon = true) {
            while (true) {
                sockets += runCatching { server.accept() }.getOrNull() ?: break
                connections.incrementAndGet()
            }
        }

        override fun close() {
            server.close()
            acceptor.join(5_000L)
            sockets.forEach { runCatching { it.close() } }
        }
    }

    private class Admission {
        val signer = Keys.generate()
        val secret = "single-use-fixture-token"
        private var consumed = false
        private val admitted = mutableSetOf<String>()

        @Synchronized fun connect(client: String, supplied: String): String? {
            if (supplied.isEmpty()) return if (client in admitted) null else "unauthorised client"
            if (supplied != secret || consumed) return "admission secret already consumed"
            consumed = true
            admitted += client
            return null
        }

        @Synchronized fun permits(client: String): Boolean = client in admitted
    }

    private class LocalSignerRelay(private val admission: Admission? = null) : Closeable {
        val signer = admission?.signer ?: Keys.generate()
        private val outsider = Keys.generate()
        private val server = ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
        val url = "ws://127.0.0.1:${server.localPort}"
        val methods = CopyOnWriteArrayList<String>()
        val connectSecrets = CopyOnWriteArrayList<String>()
        @Volatile var relayProposal: List<String>? = listOf("wss://new.example")
        @Volatile var unsupported = false
        /** Off: a working relay that the signer is not on. */
        @Volatile var answers = true
        @Volatile var upgradeDelayMillis = 0L
        @Volatile private var closed = false
        private val peers = CopyOnWriteArrayList<Peer>()
        private val executor = Executors.newCachedThreadPool()

        init {
            executor.execute {
                while (!closed) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    val peer = Peer(socket)
                    peers += peer
                    executor.execute { runCatching { peer.run() }; peer.close() }
                }
            }
        }

        private inner class Peer(private val socket: Socket) : Closeable {
            private val input = BufferedInputStream(socket.getInputStream())
            private val output = socket.getOutputStream()
            private val subscriptions = CopyOnWriteArrayList<String>()

            fun run() {
                val headers = StringBuilder()
                while (!headers.endsWith("\r\n\r\n")) {
                    val byte = input.read()
                    if (byte < 0 || headers.length > 8192) return
                    headers.append(byte.toChar())
                }
                if (upgradeDelayMillis > 0) Thread.sleep(upgradeDelayMillis)
                val key = headers.lines().first { it.startsWith("Sec-WebSocket-Key:", true) }.substringAfter(':').trim()
                val accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))
                output.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n").toByteArray())
                output.flush()
                while (!closed) {
                    val first = input.read()
                    if (first < 0) return
                    val second = input.read()
                    var length = second and 127
                    if (length == 126) length = (input.read() shl 8) or input.read()
                    if (length == 127 || length > 65535) return
                    val mask = if ((second and 128) != 0) readBytes(4) else null
                    val payload = readBytes(length)
                    if (mask != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
                    when (first and 15) {
                        8 -> { frame(8, byteArrayOf()); return }
                        9 -> frame(10, payload)
                        1 -> handle(Json.parseToJsonElement(payload.toString(Charsets.UTF_8)).jsonArray)
                    }
                }
            }

            private fun readBytes(size: Int): ByteArray {
                val bytes = ByteArray(size)
                var offset = 0
                while (offset < size) {
                    val read = input.read(bytes, offset, size - offset)
                    if (read < 0) error("socket closed")
                    offset += read
                }
                return bytes
            }

            @Synchronized private fun frame(opcode: Int, bytes: ByteArray) {
                output.write(128 or opcode)
                if (bytes.size < 126) output.write(bytes.size) else {
                    output.write(126); output.write(bytes.size shr 8); output.write(bytes.size and 255)
                }
                output.write(bytes)
                output.flush()
            }

            fun send(value: JsonArray) = frame(1, value.toString().toByteArray())

            private fun handle(message: JsonArray) {
                when (message[0].jsonPrimitive.content) {
                    "REQ" -> {
                        val id = message[1].jsonPrimitive.content
                        subscriptions += id
                        send(buildJsonArray { add("EOSE"); add(id) })
                    }
                    "CLOSE" -> subscriptions.remove(message[1].jsonPrimitive.content)
                    "EVENT" -> {
                        val event = Event.fromJson(message[1].toString())
                        if (!event.verify()) return
                        send(buildJsonArray { add("OK"); add(event.id().toHex()); add(true); add("") })
                        if (!answers) return
                        val plain = nip44Decrypt(signer.secretKey(), event.author(), event.content())
                        val request = Json.parseToJsonElement(plain).jsonObject
                        val method = request.getValue("method").jsonPrimitive.content
                        val id = request.getValue("id").jsonPrimitive.content
                        methods += method
                        val admissionError = if (method == "connect") {
                            val supplied = request.getValue("params").jsonArray.getOrNull(1)?.jsonPrimitive?.contentOrNull.orEmpty()
                            connectSecrets += supplied
                            admission?.connect(event.author().toHex(), supplied)
                        } else if (admission != null && !admission.permits(event.author().toHex())) {
                            "unauthorised client"
                        } else null
                        val result: JsonElement = when (method) {
                            "connect" -> JsonPrimitive("ack")
                            "get_public_key" -> JsonPrimitive(signer.publicKey().toHex())
                            "ping" -> JsonPrimitive("pong")
                            "switch_relays" -> relayProposal?.let { JsonArray(it.map(::JsonPrimitive)) } ?: JsonNull
                            "sign_event" -> {
                                val unsigned = request.getValue("params").jsonArray[0].jsonPrimitive.content
                                JsonPrimitive(UnsignedEvent.fromJson(unsigned).signWithKeys(signer).asJson())
                            }
                            else -> JsonNull
                        }
                        fun response(author: Keys = signer, replyId: String = id, recipient: PublicKey = event.author(), bad: Boolean = false): Event {
                            val body = buildJsonObject {
                                put("id", replyId)
                                if (admissionError != null) put("error", admissionError)
                                else if (unsupported && method == "switch_relays") put("error", "unsupported method")
                                else put("result", if (bad) JsonArray(listOf(JsonPrimitive("wss://attacker.example"))) else result)
                            }
                            return EventBuilder(Kind(24133u), nip44Encrypt(author.secretKey(), event.author(), body.toString(), Nip44Version.V2))
                                .tags(listOf(Tag.publicKey(recipient))).signWithKeys(author)
                        }
                        if (method == "switch_relays" && !unsupported) {
                            broadcast(response(author = outsider, bad = true))
                            broadcast(response(replyId = "wrong-id", bad = true))
                            broadcast(response(recipient = outsider.publicKey(), bad = true))
                        }
                        broadcast(response())
                    }
                }
            }

            fun event(event: Event) {
                for (id in subscriptions) runCatching {
                    send(buildJsonArray { add("EVENT"); add(id); add(Json.parseToJsonElement(event.asJson())) })
                }
            }
            override fun close() { runCatching { socket.close() }; peers.remove(this) }
        }

        private fun broadcast(event: Event) { peers.forEach { it.event(event) } }
        override fun close() {
            closed = true
            server.close()
            peers.toList().forEach { it.close() }
            executor.shutdown()
            check(executor.awaitTermination(5, TimeUnit.SECONDS)) { "Fixture socket threads did not stop" }
        }
    }
}
