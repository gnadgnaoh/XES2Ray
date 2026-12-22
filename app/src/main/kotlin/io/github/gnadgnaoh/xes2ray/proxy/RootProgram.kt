package io.github.gnadgnaoh.xes2ray.proxy

import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Runs [command] as root. */
class RootProgram(command: String) : Partner {
    private val process = ProcessBuilder("su", "-c", command).start()

    override val input = process.inputStream
    override val output = process.outputStream

    override val lastWords: String get() {
        process.waitFor(1, TimeUnit.SECONDS)
        // Something else may keep the other end open, so there may be no end to wait for.
        val words = ByteArray(process.errorStream.available().coerceAtMost(4096))
        return String(words, 0, process.errorStream.read(words).coerceAtLeast(0)).trim()
    }

    /** It ends when there is nothing more to read. To stop only `su` could leave it behind. */
    override fun close() {
        thread {
            output.close()
            if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroy()
        }
    }
}
