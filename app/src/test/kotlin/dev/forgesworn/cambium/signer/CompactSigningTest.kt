package dev.forgesworn.cambium.signer

import kotlinx.serialization.json.*
import kotlin.test.*

class CompactSigningTest {
    private val signer = "ab".repeat(32)

    private fun event(tags: Int = 0, content: String = "", extra: Map<String, JsonElement> = emptyMap()) = JsonObject(mapOf(
        "pubkey" to JsonPrimitive(signer),
        "created_at" to JsonPrimitive(1_700_000_000L),
        "kind" to JsonPrimitive(3),
        "tags" to JsonArray(List(tags) { JsonArray(listOf(JsonPrimitive("p"), JsonPrimitive("cd".repeat(32)))) }),
        "content" to JsonPrimitive(content),
    ) + extra).toString()

    private fun response(result: JsonElement? = null, error: JsonElement? = null) = JsonObject(buildMap {
        put("id", JsonPrimitive("request"))
        result?.let { put("result", it) }
        error?.let { put("error", it) }
    })

    private fun signed(vararg changes: Pair<String, JsonElement?>): JsonObject {
        val reply = mapOf("id" to JsonPrimitive("11".repeat(32)), "pubkey" to JsonPrimitive(signer),
            "created_at" to JsonPrimitive(1_700_000_005L), "sig" to JsonPrimitive("22".repeat(64))) + changes
        return response(JsonPrimitive(JsonObject(reply.filterValues { it != null }.mapValues { it.value!! }).toString()))
    }

    @Test fun `only an event over the standard limit is treated as large`() {
        assertFalse(CompactSigning.exceedsStandardRequest(event()))
        assertFalse(CompactSigning.exceedsStandardRequest(event(content = "a".repeat(12_000))))
        assertTrue(CompactSigning.exceedsStandardRequest(event(content = "a".repeat(12_800))))
    }

    @Test fun `escaped quote marks and multi-byte text count towards the limit`() {
        // 7,000 characters are far under the limit until each one is escaped or encoded.
        assertFalse(CompactSigning.exceedsStandardRequest(event(content = "a".repeat(7_000))))
        assertTrue(CompactSigning.exceedsStandardRequest(event(content = "\"".repeat(7_000))))
        assertTrue(CompactSigning.exceedsStandardRequest(event(content = "é".repeat(7_000))))
    }

    @Test fun `a request the board could not read is recognised`() {
        fun params(length: Int) = CompactSigning.params(event(content = "a".repeat(length)))
        assertFalse(CompactSigning.isUnreadable(params(18_432)))
        assertTrue(CompactSigning.isUnreadable(params(20_480)))
    }

    @Test fun `the event goes as an object with only the fields that are signed`() {
        val params = CompactSigning.params(event(tags = 2, extra = mapOf("id" to JsonPrimitive("x"), "note" to JsonPrimitive("y"))))
        assertEquals(setOf("pubkey", "created_at", "kind", "tags", "content"), params.single().jsonObject.keys)
        assertEquals(2, params.single().jsonObject.getValue("tags").jsonArray.size)
    }

    @Test fun `support is a clear yes or a clear no or stays unknown`() {
        fun methods(vararg names: String) = buildJsonObject { put("version", 1); put("methods", JsonArray(names.map(::JsonPrimitive))) }
        assertEquals(true, CompactSigning.isAdvertised(response(JsonPrimitive(methods("sign_event", "sign_event_compact").toString()))))
        assertEquals(true, CompactSigning.isAdvertised(response(methods("sign_event_compact"))))
        assertEquals(false, CompactSigning.isAdvertised(response(JsonPrimitive(methods("sign_event").toString()))))
        assertEquals(false, CompactSigning.isAdvertised(response(error = JsonPrimitive("Unknown method"))))
        assertNull(CompactSigning.isAdvertised(response(error = JsonPrimitive("busy"))))
        listOf(JsonPrimitive("pong"), JsonNull, JsonArray(emptyList()), JsonPrimitive("""{"methods":"all"}""")).forEach {
            assertNull(CompactSigning.isAdvertised(response(it)), it.toString())
        }
    }

    @Test fun `errors are read and an empty one is no error`() {
        assertNull(CompactSigning.errorOf(response(JsonPrimitive("ok"))))
        assertNull(CompactSigning.errorOf(response(JsonPrimitive("ok"), JsonNull)))
        assertNull(CompactSigning.errorOf(response(JsonPrimitive("ok"), JsonPrimitive(""))))
        assertEquals("user denied", CompactSigning.errorOf(response(error = JsonPrimitive("user denied"))))
        assertNotNull(CompactSigning.errorOf(response(error = buildJsonObject { put("code", -4) })))
    }

    @Test fun `the signed event keeps our content and takes the rest from the reply`() {
        val params = CompactSigning.params(event(tags = 1, content = "ours"))
        val result = Json.parseToJsonElement(CompactSigning.rebuild(params,
            signed("content" to JsonPrimitive("theirs"), "kind" to JsonPrimitive(1)), signer)!!).jsonObject
        assertEquals("ours", result.getValue("content").jsonPrimitive.content)
        assertEquals(3, result.getValue("kind").jsonPrimitive.int)
        assertEquals(1_700_000_005L, result.getValue("created_at").jsonPrimitive.long)
        assertEquals("11".repeat(32), result.getValue("id").jsonPrimitive.content)
        assertEquals("22".repeat(64), result.getValue("sig").jsonPrimitive.content)
    }

    @Test fun `a reply for another identity or with a part missing is not used`() {
        val params = CompactSigning.params(event())
        assertNull(CompactSigning.rebuild(params, signed("pubkey" to JsonPrimitive("ef".repeat(32))), signer))
        listOf("id", "sig", "pubkey", "created_at").forEach {
            assertNull(CompactSigning.rebuild(params, signed(it to null), signer), it)
        }
        assertNull(CompactSigning.rebuild(params, response(JsonPrimitive("not json")), signer))
        assertNull(CompactSigning.rebuild(params, response(), signer))
    }
}
