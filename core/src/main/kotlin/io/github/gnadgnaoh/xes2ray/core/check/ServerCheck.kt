package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.model.Server
import java.io.IOException
import java.util.Base64
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import kotlin.concurrent.thread

/**
 * Tries servers through a core that runs with [CoreConfig.forChecks]. [connect] gets the time in
 * milliseconds after which waiting for an answer has to end with an [IOException].
 */
internal class ServerCheck(private val connect: (limit: Int) -> Line) {
    private val reasons = Reasons()

    /** Has to get what the core prints. */
    fun hear(line: String) = reasons.read(line)

    /** Waits for the answers. Several servers can be tried at the same time. */
    fun of(server: Server): Check {
        val at = System.currentTimeMillis()
        return try {
            through(server, NEARBY, LIMIT) {
                val opening = time { it.ask("/generate_204") }
                val followLimit = (opening * 4).coerceIn(2_000, LIMIT / 2)
                // None of these says anything about whether the server works.
                val country = later { through(server, PLACE, followLimit) { line -> LOCATION.find(line.ask("/cdn-cgi/trace"))?.groupValues?.last() } }
                val ipv6 = later { through(server, IPV6, followLimit) { line -> line.ask("/generate_204") } }
                val delay = later { List(3) { _ -> time { it.ask("/generate_204") } }.min() }
                // Something else may have held up all of the later answers.
                Check(at, opening, minOf(opening, delay.get() ?: opening), country.get(), ipv6.get() != null)
            }
        } catch (_: IOException) {
            val late = System.currentTimeMillis() - at >= LIMIT
            val tag = CoreConfig.tagOf(server)
            // It closes the connection first and then prints why.
            var reason = reasons.of(tag)
            var waited = 0
            while (reason == null && waited < 300) {
                Thread.sleep(20)
                waited += 20
                reason = reasons.of(tag)
            }
            reason = reason ?: Reason("timeout").takeIf { late }
            Check(at, problem = Reasons.explain(reason), details = reason?.words)
        }
    }

    private fun <T> through(server: Server, host: String, limit: Int, talk: (Conversation) -> T): T = connect(limit).use { line ->
        val conversation = Conversation(line, host)
        val user = Base64.getEncoder().encodeToString("${server.id}:${server.id}".encodeToByteArray())
        conversation.send("CONNECT $host:80 HTTP/1.1", "Proxy-Authorization: Basic $user")
        talk(conversation)
    }

    private inline fun time(action: () -> Unit): Int {
        val start = System.nanoTime()
        action()
        return ((System.nanoTime() - start) / 1_000_000).toInt()
    }

    private fun <T> later(action: () -> T): Future<T?> {
        val task = FutureTask {
            try {
                action()
            } catch (_: IOException) {
                null
            }
        }
        thread(isDaemon = true) { task.run() }
        return task
    }

    /** Just enough of HTTP. */
    private class Conversation(private val line: Line, private val host: String) {
        fun ask(path: String): String = send("GET $path HTTP/1.1")

        /** Returns the answer with its headers. */
        fun send(request: String, vararg headers: String): String {
            line.output.write((listOf(request, "Host: $host") + headers + listOf("", "")).joinToString("\r\n").encodeToByteArray())
            line.output.flush()
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) {
                if (head.length > LONGEST) throw IOException("the answer is too long")
                head.append(byte().toChar())
            }
            val length = LENGTH.find(head)?.groupValues?.last()?.toInt() ?: 0
            repeat(minOf(length, LONGEST)) { head.append(byte().toChar()) }
            return head.toString()
        }

        private fun byte(): Int = line.input.read().also { if (it < 0) throw IOException("the connection was closed") }
    }

    private companion object {
        const val LIMIT = 10_000

        /** Google and Cloudflare have servers for these in most countries. */
        const val NEARBY = "www.gstatic.com"
        const val PLACE = "cp.cloudflare.com"

        /** This one has no IPv4 address. */
        const val IPV6 = "ipv6.google.com"

        val LOCATION = Regex("^loc=([A-Z]{2})$", RegexOption.MULTILINE)

        const val LONGEST = 64 * 1024
        val LENGTH = Regex("\r\ncontent-length: *(\\d+)\r\n", RegexOption.IGNORE_CASE)
    }
}
