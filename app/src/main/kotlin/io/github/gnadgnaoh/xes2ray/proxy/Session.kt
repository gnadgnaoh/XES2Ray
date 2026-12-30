package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.daemon.Message
import io.github.gnadgnaoh.xes2ray.core.daemon.Messages
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlin.concurrent.thread
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** A program that we talk with. */
interface Partner : Closeable {
    val input: InputStream
    val output: OutputStream

    /** What it said when it ended. */
    val lastWords: String
}

/** The daemon does not do what it was asked to. */
class Refusal(reason: String) : IOException(reason)

/** One conversation with the daemon. [heard] gets everything that is not an answer, on a thread of its own. */
class Session(private val partner: Partner, private val heard: (Message) -> Unit) : Closeable {
    private val messages = Messages(partner.input, partner.output)
    private val writing = Mutex()
    private val answers = HashMap<Int, CompletableDeferred<JsonElement>>()
    private var calls = 0
    private val greeting = CompletableDeferred<Unit>()
    private val end = CompletableDeferred<IOException>()

    init {
        thread(name = "daemon", isDaemon = true) { listen() }
    }

    /** Waits for the first word of the daemon, or tells why there will not be one. */
    suspend fun greet() = greeting.await()

    /** Waits until one side ends the conversation, and returns why. */
    suspend fun end(): IOException = end.await()

    /** Returns the answer. */
    suspend fun ask(method: String, params: JsonObject = EmptyObject): JsonElement {
        val answer = CompletableDeferred<JsonElement>()
        val id = synchronized(answers) {
            calls++
            answers[calls] = answer
            calls
        }
        if (end.isCompleted) throw end.await()
        withContext(Dispatchers.IO) { writing.withLock { messages.send(id, method, params) } }
        return try {
            withTimeoutOrNull(LIMIT) { answer.await() } ?: throw IOException("the daemon does not answer")
        } finally {
            synchronized(answers) { answers.remove(id) }
        }
    }

    override fun close() = partner.close()

    private fun listen() {
        val reason = try {
            while (true) take(messages.next() ?: break)
            IOException(partner.lastWords)
        } catch (e: IOException) {
            e
        }
        end.complete(reason)
        greeting.completeExceptionally(reason)
        synchronized(answers) { answers.values.forEach { it.completeExceptionally(reason) } }
    }

    private fun take(message: Message) {
        when (message) {
            is Message.Answer -> answer(message.id)?.complete(message.result)
            is Message.Refusal -> answer(message.id)?.completeExceptionally(Refusal(message.reason))
            is Message.Failure -> throw Refusal(message.reason)
            else -> {
                heard(message)
                greeting.complete(Unit)
            }
        }
    }

    private fun answer(id: Int) = synchronized(answers) { answers.remove(id) }

    private companion object {
        /** In milliseconds. It can take the daemon a while to find out that the core does not work. */
        const val LIMIT = 60_000L
    }
}
