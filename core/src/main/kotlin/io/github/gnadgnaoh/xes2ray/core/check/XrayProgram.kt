package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread
import kotlinx.serialization.json.JsonObject

/** Xray without root, to try things out. */
class XrayProgram(private val file: File, private val environment: Map<String, String> = emptyMap()) {
    /** What Xray has against [config], or null if it accepts it. */
    fun complaint(config: JsonObject): String? {
        val process = start(config, "run", "-test", "-c", "stdin:")
        try {
            val output = process.inputStream.bufferedReader().readLines().filter(String::isNotBlank)
            return if (process.waitFor() == 0) null else output.lastOrNull() ?: "Xray ${process.exitValue()}"
        } finally {
            process.destroy()
        }
    }

    /** What it has against [server] with the settings and the other servers of [library]. */
    fun complaint(library: Library, server: Server): String? {
        val config = XrayConfig(library.settings, library.plus(server).servers, ipv6 = true)
        // Nothing gets opened, but it has to look like a socket.
        return complaint(config.forChecks(listOf(server), "/door"))
    }

    /** Starts Xray, and gives every line it prints to [read] on a thread of its own. */
    fun run(config: JsonObject, read: (String) -> Unit): Process {
        val process = start(config, "run", "-c", "stdin:")
        thread(name = "xray", isDaemon = true) {
            try {
                process.inputStream.bufferedReader().forEachLine(action = read)
            } catch (_: IOException) {
                // It was stopped.
            }
        }
        return process
    }

    private fun start(config: JsonObject, vararg arguments: String): Process {
        val process = ProcessBuilder(file.path, *arguments).redirectErrorStream(true).apply { environment() += environment }.start()
        try {
            process.outputStream.use { it.write(config.toString().encodeToByteArray()) }
        } catch (_: IOException) {
            // It ended before it read the config, and has printed why.
        }
        return process
    }
}
