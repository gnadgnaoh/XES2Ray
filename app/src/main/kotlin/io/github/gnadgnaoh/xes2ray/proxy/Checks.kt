package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.core.check.Line
import io.github.gnadgnaoh.xes2ray.core.check.ServerChecks
import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.newId
import io.github.gnadgnaoh.xes2ray.data.Store
import io.github.gnadgnaoh.xes2ray.system.note
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Tries servers from the app itself, whose connections do not go through the proxy. */
class Checks(
    private val store: Store,
    private val scope: CoroutineScope,
    core: CoreProgram,
    /** Has a short path, as those of sockets cannot be long. */
    private val directory: File,
    /** The DNS servers of the network. */
    private val resolvers: () -> List<String>,
    private val isShutOut: () -> Boolean,
) {
    private val checks = ServerChecks(core, ::connect)
    private val current = MutableStateFlow(emptySet<String>())

    /** Ids of the servers that are being tried. */
    val running: StateFlow<Set<String>> = current.asStateFlow()

    /** What comes out of it goes into the library. */
    fun start(ids: Collection<String>) {
        val new = ids.toSet() - current.value
        if (new.isEmpty()) return
        current.update { it + new }
        scope.launch {
            val library = store.loaded()
            val servers = library.servers.filter { it.id in new }
            val config = CoreConfig(library.settings, library.servers, ipv6 = true)
            withContext(Dispatchers.IO) {
                try {
                    checks.run(servers, config, File(directory, newId()), resolvers(), ::finish)
                } catch (e: IOException) {
                    val problem = Text("The core does not run on this phone", "Lõi không chạy được trên máy này")
                    for (server in servers) finish(server, Check(System.currentTimeMillis(), problem = problem, details = e.message))
                }
            }
            current.update { it - new }
        }
    }

    private fun finish(server: Server, check: Check) {
        note("the server ${server.name}: $check")
        store.change { library ->
            // By now it may have other settings, or be gone.
            val same = library.servers.any { it.id == server.id && it.outbound == server.outbound }
            // Then the core only finds out that nobody answers.
            val isLocked = check.problem != null && isShutOut() && library.isNearby(server)
            if (same) library.copy(checks = library.checks + (server.id to if (isLocked) check.copy(problem = LOCKED) else check)) else library
        }
        current.update { it - server.id }
    }
}

private val LOCKED = Text(
    "Android does not let the app into the local network. Give it the permission “Nearby devices”.",
    "Android chưa cho app vào mạng nội bộ. Hãy cấp quyền “Thiết bị ở gần” cho XES2Ray.",
)

private fun connect(door: String, limit: Int): Line {
    val socket = connectTo(door)
    socket.soTimeout = limit
    return object : Line {
        override val input = socket.inputStream
        override val output = socket.outputStream
        override fun close() = socket.close()
    }
}
