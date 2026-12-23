package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlinx.serialization.json.JsonObject

/** A connection to Xray. */
interface Line : Closeable {
    val input: InputStream
    val output: OutputStream
}

/**
 * Tries servers with an Xray that runs for nothing else. [connect] opens the Unix socket with the given
 * path. Its other number is the time in milliseconds after which waiting for an answer has to end with
 * an [IOException].
 */
class ServerChecks(private val program: XrayProgram, private val connect: (door: String, limit: Int) -> Line) {
    /**
     * Returns when all [servers] have been tried in the way in which [config] would use them. [finish] is
     * called from several threads. [door] is a path at which Xray can have a socket. If there are
     * [resolvers], it asks these for names instead of Android.
     */
    fun run(servers: List<Server>, config: XrayConfig, door: File, resolvers: List<String> = emptyList(), finish: (Server, Check) -> Unit) {
        var left = servers
        while (left.isNotEmpty()) {
            val complaint = tryAll(left, config.forChecks(left, door.path, resolvers), door, finish) ?: return
            // Xray does not start with a server it does not like. It says which one that is.
            val bad = left.filter { XrayConfig.tagOf(it) in complaint }.ifEmpty { left }
            for (server in bad) finish(server, Check(System.currentTimeMillis(), problem = NOT_ACCEPTED, details = complaint))
            left = left - bad.toSet()
        }
    }

    /** If Xray does not start, this returns the reason. */
    private fun tryAll(servers: List<Server>, setup: JsonObject, door: File, finish: (Server, Check) -> Unit): String? {
        val check = ServerCheck { limit -> connect(door.path, limit) }
        val xray = program.run(setup, check::hear)
        try {
            while (!opens(door)) {
                if (!xray.isAlive) return program.complaint(setup) ?: "Xray ${xray.exitValue()}"
                Thread.sleep(20)
            }
            val threads = Executors.newFixedThreadPool(AT_ONCE)
            try {
                threads.invokeAll(servers.map { Callable { finish(it, check.of(it)) } }).forEach { it.get() }
            } finally {
                threads.shutdownNow()
            }
            return null
        } finally {
            xray.destroy()
            door.delete()
        }
    }

    private fun opens(door: File): Boolean = try {
        connect(door.path, 1000).close()
        true
    } catch (_: IOException) {
        false
    }

    private companion object {
        const val AT_ONCE = 8
        val NOT_ACCEPTED = Text("Xray does not accept these settings", "Xray không nhận cấu hình này")
    }
}
