package io.github.gnadgnaoh.xes2ray.vpn

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

/** Listens at the Unix socket [file], and has [welcome] take care of one visitor after the other. */
class Door(file: File, private val welcome: (LocalSocket) -> Unit) : Closeable {
    private val socket = LocalSocket()

    init {
        file.delete()
        socket.bind(LocalSocketAddress(file.path, LocalSocketAddress.Namespace.FILESYSTEM))
        val listener = LocalServerSocket(socket.fileDescriptor)
        thread(name = file.name, isDaemon = true) { listen(listener) }
    }

    private fun listen(listener: LocalServerSocket) {
        while (true) {
            val visitor = try {
                listener.accept()
            } catch (_: IOException) {
                return
            }
            try {
                visitor.use(welcome)
            } catch (_: IOException) {
                // It has not waited for the answer.
            }
        }
    }

    override fun close() {
        try {
            // Only this wakes up who waits for visitors.
            Os.shutdown(socket.fileDescriptor, OsConstants.SHUT_RDWR)
        } catch (_: ErrnoException) {
            // There is nobody.
        }
        socket.close()
    }
}
