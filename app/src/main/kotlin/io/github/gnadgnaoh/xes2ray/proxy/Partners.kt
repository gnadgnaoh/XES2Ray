package io.github.gnadgnaoh.xes2ray.proxy

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.File
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** A program that this app starts, with the messages on its input and output. */
class ChildProgram(command: List<String>, directory: File? = null) : Partner {
    private val process = ProcessBuilder(command).directory(directory).start()
    private val errorBuffer = ByteArray(4096)
    private var errorLength = 0
    private val errorLock = Any()

    private val stderrThread = thread(name = "stderr", isDaemon = true) {
        val chunk = ByteArray(1024)
        try {
            while (true) {
                val read = process.errorStream.read(chunk)
                if (read <= 0) break
                synchronized(errorLock) {
                    val copy = read.coerceAtMost(errorBuffer.size - errorLength)
                    if (copy > 0) {
                        chunk.copyInto(errorBuffer, errorLength, 0, copy)
                        errorLength += copy
                    }
                }
            }
        } catch (_: IOException) {
            // The child has ended.
        }
    }

    override val input = process.inputStream
    override val output = process.outputStream

    override val lastWords: String get() {
        val ended = process.waitFor(1, TimeUnit.SECONDS)
        // Something else may keep the other end open, so there may be no end to wait for.
        if (ended) stderrThread.join(500)
        val text = synchronized(errorLock) { String(errorBuffer, 0, errorLength).trim() }
        return if (text.isEmpty() && ended && process.exitValue() != 0) "it has ended with the code ${process.exitValue()}" else text
    }

    /** It ends when there is nothing more to read. To stop only `su` could leave it behind. */
    override fun close() {
        thread {
            try {
                output.close()
            } catch (_: IOException) {
                // It has ended without reading everything.
            }
            if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroy()
        }
    }
}

/** Whoever listens at the Unix socket [path]. */
class Listener(path: String) : Partner {
    private val socket = connectTo(path)

    override val input = socket.inputStream
    override val output = socket.outputStream
    override val lastWords = ""

    /** The other side only hears about it if nobody waits for its words here any more. */
    override fun close() {
        try {
            socket.shutdownInput()
            socket.shutdownOutput()
        } catch (_: IOException) {
            // It was faster.
        }
        socket.close()
    }
}

fun connectTo(path: String): LocalSocket {
    val socket = LocalSocket()
    try {
        socket.connect(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
    } catch (e: IOException) {
        socket.close()
        throw e
    }
    return socket
}

/** Waits until it has done its work. Returns what went wrong. */
fun Partner.finish(): String {
    input.reader().forEachLine {}
    return lastWords
}
