package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread
import kotlinx.serialization.json.JsonObject

/** The core at the place [file], without root and to try things out. It says no to a config that it cannot follow. */
class CoreProgram(private val file: File) {
    /** What it has against [server] with the settings of [library], together with the other servers. */
    fun complaint(library: Library, server: Server): String? {
        val config = CoreConfig(library.settings, library.plus(server).servers, ipv6 = true)
        // Nothing gets opened, but it has to look like a socket.
        return complaint(config.forChecks(listOf(server), "/door"))
    }

    /** What it has against [config], or null if it accepts it. */
    fun complaint(config: JsonObject): String? {
        val process = start(config, "run", "-test", "-c", "stdin:")
        try {
            val output = process.inputStream.bufferedReader().readLines().filter(String::isNotBlank)
            return if (process.waitFor() == 0) null else output.lastOrNull() ?: "it has ended with the code ${process.exitValue()}"
        } finally {
            process.destroy()
        }
    }

    /** Starts it, and gives every line it prints to [read] on a thread of its own. */
    fun run(config: JsonObject, read: (String) -> Unit): Process {
        val process = start(config, "run", "-c", "stdin:")
        thread(name = "core", isDaemon = true) {
            try {
                process.inputStream.bufferedReader().forEachLine(action = read)
            } catch (_: IOException) {
                // It was stopped.
            }
        }
        return process
    }

    private fun start(config: JsonObject, vararg arguments: String): Process {
        val process = ProcessBuilder(file.path, *arguments).redirectErrorStream(true).start()
        try {
            process.outputStream.use { it.write(config.toString().encodeToByteArray()) }
        } catch (_: IOException) {
            // It ended before it read the config, and has printed why.
        }
        return process
    }
}
