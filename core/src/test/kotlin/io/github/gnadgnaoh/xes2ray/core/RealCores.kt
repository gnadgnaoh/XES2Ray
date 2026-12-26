package io.github.gnadgnaoh.xes2ray.core

import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.core.check.Cores
import io.github.gnadgnaoh.xes2ray.core.config.complete
import io.github.gnadgnaoh.xes2ray.core.model.Core
import java.io.File
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assume.assumeTrue

/** Runs the real cores. Tests that need them are skipped unless CORE_BIN and XRAY_BIN name them. */
val realCores: Cores get() = Cores(program("CORE_BIN"), program("XRAY_BIN"))

private fun program(variable: String): CoreProgram {
    val file = File(System.getenv(variable).orEmpty())
    assumeTrue("$variable is not set", file.canExecute())
    return CoreProgram(file)
}

/** What one of the cores has against [config], or null if all of them accept it. */
fun complaint(config: JsonObject): String? = Core.entries.firstNotNullOfOrNull { core -> complaint(core, config)?.let { "$core: $it" } }

/** The daemon lets our core have SOCKS where Xray gets the network device. */
fun complaint(core: Core, config: JsonObject): String? {
    val inbounds = (config.getValue("inbounds") as JsonArray).map { it.jsonObject }.map {
        if (core == Core.Xray || it.text("protocol") != "tun") return@map it
        JsonObject(it + json("protocol" to "socks", "listen" to "127.0.0.1", "port" to 1, "settings" to json("udp" to true)))
    }
    return realCores.of(core).complaint(JsonObject(config + ("inbounds" to JsonArray(inbounds))))
}

/** Complaints about each of [outbounds], found by halving. One process is enough when there are none. */
fun CoreProgram.complaints(outbounds: Map<String, JsonObject>): Map<String, String> {
    val tagged = outbounds.values.mapIndexed { i, outbound -> complete(outbound.setting("tag", "$i")) }
    val complaint = complaint(json("outbounds" to tagged)) ?: return emptyMap()
    if (outbounds.size == 1) return mapOf(outbounds.keys.single() to complaint.substringAfterLast(" > "))
    val halves = outbounds.entries.chunked((outbounds.size + 1) / 2) { half -> half.associate { it.toPair() } }
    return halves.parallelStream().map { complaints(it) }.toList().fold(emptyMap()) { all, some -> all + some }
}
