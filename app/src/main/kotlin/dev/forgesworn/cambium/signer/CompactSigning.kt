package dev.forgesworn.cambium.signer

import kotlinx.serialization.json.*

/**
 * Heartwood's compact way to sign an event that is too large for the standard one. Pure Kotlin: no
 * Android and no rust-nostr, so every decision here is JVM-testable.
 *
 * NIP-46 carries the event as a string inside the request, so each quote mark in it is escaped, and
 * the reply repeats the whole signed event. Heartwood accepts 12,800 bytes of request that way.
 * `sign_event_compact` carries the event as a JSON object and answers with only the id, signature,
 * pubkey and timestamp, and for that the limit is 18,944 bytes. Permissions, approval and what the
 * board shows are the same for both.
 *
 * Only an event over the standard limit goes this way. Everything else is signed as before.
 */
internal object CompactSigning {
    const val METHOD = "sign_event_compact"
    const val CAPABILITIES_METHOD = "heartwood_capabilities"

    /** Heartwood's limit for a decrypted request in the standard form, less room for the
     * differences between this measurement and the envelope rust-nostr writes. */
    private const val STANDARD_REQUEST_BYTES = 12_800 - 200

    /** NIP-44 pads anything longer than this to 24 KB, and the relay message is then over the
     * 32 KB Heartwood reads. It drops such a message without answering. */
    private const val READABLE_REQUEST_BYTES = 20_480

    private const val LONGEST_ID = "00000000-0000-0000-0000-000000000000"

    fun exceedsStandardRequest(unsignedEventJson: String): Boolean =
        requestBytes("sign_event", JsonArray(listOf(JsonPrimitive(unsignedEventJson)))) > STANDARD_REQUEST_BYTES

    fun isUnreadable(params: JsonArray): Boolean = requestBytes(METHOD, params) > READABLE_REQUEST_BYTES

    private fun requestBytes(method: String, params: JsonArray): Int =
        RelaySwitch.request(LONGEST_ID, method, params).toByteArray().size

    /** The event as an object, holding only the fields that are signed. */
    fun params(unsignedEventJson: String): JsonArray {
        val event = Json.parseToJsonElement(unsignedEventJson).jsonObject
        return JsonArray(listOf(JsonObject(SIGNED_FIELDS.associateWith { event.getValue(it) })))
    }

    /** Whether the signer says it signs this way, or null when its answer settles nothing. A signer
     * that has never heard of the question is a plain NIP-46 signer, which is a no. */
    fun isAdvertised(response: JsonObject): Boolean? {
        errorOf(response)?.let { error ->
            val text = error.lowercase()
            return if (UNKNOWN_METHOD.any { it in text }) false else null
        }
        val methods = objectResult(response)?.get("methods") as? JsonArray ?: return null
        return methods.any { (it as? JsonPrimitive)?.contentOrNull == METHOD }
    }

    fun errorOf(response: JsonObject): String? = when (val error = response["error"]) {
        null, JsonNull -> null
        is JsonPrimitive -> error.content.takeIf(String::isNotBlank)
        else -> error.toString()
    }

    /**
     * The full signed event, from the event we asked to have signed and the short reply. The kind,
     * tags and content are always our own. Null when the reply is malformed or names another
     * identity. The caller must still check the id and signature: that check is what makes it safe
     * for the reply to leave the content out.
     */
    fun rebuild(params: JsonArray, response: JsonObject, signerPubkeyHex: String): String? {
        val reply = objectResult(response) ?: return null
        fun text(name: String) = (reply[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val id = text("id") ?: return null
        val signature = text("sig") ?: return null
        if (text("pubkey") != signerPubkeyHex) return null
        val createdAt = (reply["created_at"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull ?: return null
        return JsonObject(params.single().jsonObject + mapOf(
            "pubkey" to JsonPrimitive(signerPubkeyHex),
            "created_at" to JsonPrimitive(createdAt),
            "id" to JsonPrimitive(id),
            "sig" to JsonPrimitive(signature),
        )).toString()
    }

    /** NIP-46 results are strings, so an object arrives as JSON inside one. */
    private fun objectResult(response: JsonObject): JsonObject? = when (val result = response["result"]) {
        is JsonObject -> result
        is JsonPrimitive -> runCatching { Json.parseToJsonElement(result.content) as? JsonObject }.getOrNull()
        else -> null
    }

    private val SIGNED_FIELDS = listOf("pubkey", "created_at", "kind", "tags", "content")
    private val UNKNOWN_METHOD = listOf("unknown method", "method not found", "unsupported", "not supported", "not implemented")
}
