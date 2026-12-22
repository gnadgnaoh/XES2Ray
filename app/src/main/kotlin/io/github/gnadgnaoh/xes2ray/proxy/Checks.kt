package io.github.gnadgnaoh.xes2ray.proxy

import android.net.LocalSocket
import android.net.LocalSocketAddress
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.check.Line
import io.github.gnadgnaoh.xes2ray.core.check.ServerChecks
import io.github.gnadgnaoh.xes2ray.core.check.XrayProgram
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.newId
import io.github.gnadgnaoh.xes2ray.data.Store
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
    program: XrayProgram,
    /** Has a short path, as those of sockets cannot be long. */
    private val directory: File,
) {
    private val checks = ServerChecks(program, ::connect)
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
            val config = XrayConfig(library.settings, library.servers, ipv6 = true)
            withContext(Dispatchers.IO) {
                try {
                    checks.run(servers, config, File(directory, newId()), ::finish)
                } catch (e: IOException) {
                    val problem = Text("Xray does not run on this phone", "Xray không chạy được trên máy này")
                    for (server in servers) finish(server, Check(System.currentTimeMillis(), problem = problem, details = e.message))
                }
            }
            current.update { it - new }
        }
    }

    private fun finish(server: Server, check: Check) {
        store.change { library ->
            // By now it may have other settings, or be gone.
            val same = library.servers.any { it.id == server.id && it.outbound == server.outbound }
            if (same) library.copy(checks = library.checks + (server.id to check)) else library
        }
        current.update { it - server.id }
    }
}

private fun connect(door: String, limit: Int): Line {
    val socket = LocalSocket()
    try {
        socket.connect(LocalSocketAddress(door, LocalSocketAddress.Namespace.FILESYSTEM))
        socket.soTimeout = limit
    } catch (e: IOException) {
        socket.close()
        throw e
    }
    return object : Line {
        override val input = socket.inputStream
        override val output = socket.outputStream
        override fun close() = socket.close()
    }
}
