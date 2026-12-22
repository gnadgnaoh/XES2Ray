package io.github.gnadgnaoh.xes2ray.core

import io.github.gnadgnaoh.xes2ray.core.config.complete
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.JsonObject
import org.junit.Assume.assumeTrue

/** Runs the real core. Tests that need it are skipped unless XRAY_BIN names a binary. */
object Xray {
    private val binary = System.getenv("XRAY_BIN").orEmpty()

    /** What `xray run -test` says about [config], or null if it accepts it. */
    fun complaint(config: JsonObject): String? {
        assumeTrue("XRAY_BIN is not set", File(binary).canExecute())
        val process = ProcessBuilder(binary, "run", "-test", "-c", "stdin:").redirectErrorStream(true).start()
        process.outputStream.use { it.write(config.toString().encodeToByteArray()) }
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor(20, TimeUnit.SECONDS)) { "xray did not finish" }
        return if (process.exitValue() == 0) null else output.lines().last(String::isNotBlank)
    }

    /** Complaints about each of [outbounds], found by halving. One process is enough when there are none. */
    fun complaints(outbounds: Map<String, JsonObject>): Map<String, String> {
        val tagged = outbounds.values.mapIndexed { i, outbound -> complete(outbound.setting("tag", "$i")) }
        val complaint = complaint(json("outbounds" to tagged)) ?: return emptyMap()
        if (outbounds.size == 1) return mapOf(outbounds.keys.single() to complaint.substringAfterLast(" > "))
        val halves = outbounds.entries.chunked((outbounds.size + 1) / 2) { half -> half.associate { it.toPair() } }
        return halves.parallelStream().map(::complaints).toList().fold(emptyMap()) { all, some -> all + some }
    }
}
