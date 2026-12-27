package io.github.gnadgnaoh.xes2ray.core

import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.core.config.complete
import java.io.File
import kotlinx.serialization.json.JsonObject
import org.junit.Assume.assumeTrue

/** The real core. Tests that need it are skipped unless CORE_BIN names it. */
val realCore: CoreProgram get() = program("CORE_BIN")

/** Something to connect to. Tests that need it are skipped unless XRAY_BIN names it. */
val xray: CoreProgram get() = program("XRAY_BIN")

private fun program(variable: String): CoreProgram {
    val file = File(System.getenv(variable).orEmpty())
    assumeTrue("$variable is not set", file.canExecute())
    return CoreProgram(file)
}

/** Complaints about each of [outbounds], found by halving. One process is enough when there are none. */
fun CoreProgram.complaints(outbounds: Map<String, JsonObject>): Map<String, String> {
    val tagged = outbounds.values.mapIndexed { i, outbound -> complete(outbound.setting("tag", "$i")) }
    val complaint = complaint(json("outbounds" to tagged)) ?: return emptyMap()
    if (outbounds.size == 1) return mapOf(outbounds.keys.single() to complaint.substringAfterLast(" > "))
    val halves = outbounds.entries.chunked((outbounds.size + 1) / 2) { half -> half.associate { it.toPair() } }
    return halves.parallelStream().map { complaints(it) }.toList().fold(emptyMap()) { all, some -> all + some }
}
