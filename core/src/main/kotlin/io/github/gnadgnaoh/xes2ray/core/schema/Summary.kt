package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonObject

private val networks = mapOf(
    "xhttp" to "XHTTP", "ws" to "WebSocket", "httpupgrade" to "HTTPUpgrade", "grpc" to "gRPC", "kcp" to "mKCP", "hysteria" to "Hysteria", "xdrive" to "XDRIVE",
)

/** The way to a server in a few words, such as "XHTTP · REALITY". */
fun summaryOf(outbound: JsonObject): String {
    val network = outbound.text("streamSettings.network")?.let { networks[it] ?: it } ?: "TCP"
    val security = outbound.text("streamSettings.security")?.takeIf { it != "none" }?.uppercase()
    val vision = "Vision".takeIf { outbound.text("settings.flow") != null }
    return listOfNotNull(network, security, vision).joinToString(" · ")
}
