package io.github.gnadgnaoh.xes2ray.core.config

import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.schema.Checks
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * [outbound] with values that suit a phone, wherever the user has not chosen any.
 *
 * Every packet wakes the radio, so connections at rest are left alone for about as long as networks
 * remember them. On the other hand a phone often loses its network, so what gets no answer is given up.
 */
internal fun forPhones(outbound: JsonObject): JsonObject {
    val out = outbound.tuned("streamSettings", outbound.text("settings.address"))
    return if (out.obj(DOWNLOAD) == null) out else out.tuned(DOWNLOAD, out.text("$DOWNLOAD.address"))
}

/** Completes the connection to [address] that is described at [stream]. */
private fun JsonObject.tuned(stream: String, address: String?): JsonObject {
    var out = this
    val network = text("$stream.network")
    val udp = usesUdp(this, stream)
    if (network == "xhttp" && text("$stream.xhttpSettings.mode") !in listOf("stream-up", "stream-one")) {
        // Xray sends one part after the other without waiting for the server. With parts of the usual
        // size, 1 MB, a slow server makes them pile up until the memory is full.
        out = out.default("$stream.xhttpSettings.scMaxEachPostBytes", 256 * 1024)
    }
    if (udp && network != "kcp" && at("$stream.xhttpSettings.xmux.hKeepAlivePeriod") == null) {
        // Many networks forget about UDP after 30 to 60 seconds. Xray would send something every 10.
        out = out.default("$stream.finalmask.quicParams.keepAlivePeriod", 30)
    }
    val socket = "$stream.sockopt"
    // Through another server there is no socket.
    if (at("$socket.dialerProxy") != null) return out
    if (!udp) {
        if (at("$socket.tcpKeepAliveIdle") == null && at("$socket.tcpKeepAliveInterval") == null) {
            out = out.default("$socket.tcpKeepAliveIdle", 240).default("$socket.tcpKeepAliveInterval", 60)
        }
        out = out.default("$socket.tcpUserTimeout", 30_000)
    }
    if (address != null && !Checks.isIp(address)) {
        // Asks Xray's own DNS, which leaves out addresses that the current network cannot reach. That is
        // also how Android gets asked, so it would only take longer to do so again if there is no answer.
        out = out.default("$socket.domainStrategy", if (udp) "ForceIPv4v6" else "ForceIP")
        if (!udp) out = out.default("$socket.happyEyeballs.tryDelayMs", 250)
    }
    return out
}

private fun JsonObject.default(path: String, value: Int) = if (at(path) == null) setting(path, JsonPrimitive(value)) else this

private fun JsonObject.default(path: String, value: String) = if (at(path) == null) setting(path, value) else this
