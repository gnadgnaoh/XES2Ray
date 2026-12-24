package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlinx.serialization.json.JsonObject

/** A connection to a core. */
interface Line : Closeable {
    val input: InputStream
    val output: OutputStream
}

/**
 * Tries servers with a core that runs for nothing else. [connect] opens the Unix socket with the given
 * path. Its other number is the time in milliseconds after which waiting for an answer has to end with
 * an [IOException].
 */
class ServerChecks(private val cores: Cores, private val connect: (door: String, limit: Int) -> Line) {
    /**
     * Returns when all [servers] have been tried in the way in which [core] would use them with [config].
     * [finish] is called from several threads. [door] is a path at which there can be a socket.
     * [resolvers] are asked for names. Without them, Xray asks Android.
     */
    fun run(servers: List<Server>, config: XrayConfig, core: Core, door: File, resolvers: List<String> = emptyList(), finish: (Server, Check) -> Unit) {
        val left = if (core == Core.Xray) servers else tryWith(cores.of(core), servers, config, door, resolvers, finish)
        // Xray cannot use addresses that only hold for one interface.
        tryWith(cores.of(Core.Xray), left, config, door, resolvers.filterNot { '%' in it }, finish)
    }

    /** Returns those that need the other core. */
    private fun tryWith(
        program: CoreProgram, servers: List<Server>, config: XrayConfig, door: File, resolvers: List<String>, finish: (Server, Check) -> Unit,
    ): List<Server> {
        val others = mutableListOf<Server>()
        var left = servers
        while (left.isNotEmpty()) {
            val complaint = tryAll(program, left, config.forChecks(left, door.path, resolvers), door, finish) ?: break
            // A core does not start with a server it does not like. It says which one that is.
            val bad = left.filter { XrayConfig.tagOf(it) in complaint }.ifEmpty { left }
            if (needsXray(complaint)) {
                others += bad
            } else {
                for (server in bad) finish(server, Check(System.currentTimeMillis(), problem = NOT_ACCEPTED, details = complaint))
            }
            left = left - bad.toSet()
        }
        return others
    }

    /** If [program] does not start, this returns the reason. */
    private fun tryAll(program: CoreProgram, servers: List<Server>, setup: JsonObject, door: File, finish: (Server, Check) -> Unit): String? {
        val check = ServerCheck { limit -> connect(door.path, limit) }
        val core = program.run(setup, check::hear)
        try {
            while (!opens(door)) {
                if (!core.isAlive) return program.complaint(setup) ?: "it has ended with the code ${core.exitValue()}"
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
            core.destroy()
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
        val NOT_ACCEPTED = Text("The core does not accept these settings", "Lõi không nhận cấu hình này")
    }
}
