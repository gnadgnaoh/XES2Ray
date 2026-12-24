package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread
import kotlinx.serialization.json.JsonObject

/** Both cores, without root and to try things out. Each says no to a config it cannot follow. */
class Cores(private val xes2ray: CoreProgram, private val xray: CoreProgram) {
    /** With programs that are in [directory] under the names that Android wants. */
    constructor(directory: File) : this(CoreProgram(File(directory, "libxes2ray-core.so")), CoreProgram(File(directory, "libxray.so")))

    fun of(core: Core): CoreProgram = if (core == Core.Xray) xray else xes2ray

    /**
     * What the core in the settings of [library] has against [server], together with the other servers. If
     * that needs Xray, this is about Xray, as it is going to take over.
     */
    fun complaint(library: Library, server: Server): String? {
        val config = XrayConfig(library.settings, library.plus(server).servers, ipv6 = true)
        // Nothing gets opened, but it has to look like a socket.
        val setup = config.forChecks(listOf(server), "/door")
        val complaint = of(library.settings.core).complaint(setup)
        return if (complaint != null && needsXray(complaint)) xray.complaint(setup) else complaint
    }
}

/** Whether our own core says in its [complaint] that it does not have something yet. */
fun needsXray(complaint: String): Boolean = "needs Xray" in complaint

/** A core at the place [file]. */
class CoreProgram(private val file: File) {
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
