package io.github.gnadgnaoh.xes2ray.core.model

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * A server as the app stores it.
 *
 * [outbound] is an Xray outbound without a tag, in the tidy form made by
 * [io.github.gnadgnaoh.xes2ray.core.link.tidy]. It is the only copy of the settings: the editor, links
 * and the generated config all work on it, so options this app has no form for survive.
 */
@Serializable
data class Server(
    val id: String,
    val name: String,
    val outbound: JsonObject,
    val note: String = "",
    /** Id of the subscription it came with. */
    val subscription: String? = null,
    /** Id of the server this one is reached through. */
    val via: String? = null,
    /** Whether it may take the place of another one that does not work. */
    val standsIn: Boolean = true,
    /** Link parameters that mean nothing to Xray, kept so that exporting gives them back. */
    val extras: Map<String, String> = emptyMap(),
)
