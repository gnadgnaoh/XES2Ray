package io.github.gnadgnaoh.xes2ray.vpn

import io.github.gnadgnaoh.xes2ray.core.daemon.Message
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.proxy.Session
import io.github.gnadgnaoh.xes2ray.system.note
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject

/** Runs xes2rayd as a child of the service with the VPN, as long as somebody needs it. */
class Keeper(
    /** Starts the daemon. */
    private val begin: () -> Partner,
    /** What to tell it about networks. */
    private val network: Flow<JsonObject>,
    /** What the user wants. Throws if there is nothing that could be done. */
    private val plan: () -> JsonObject,
    /** Hears about every change, on any thread. */
    private val show: (Status) -> Unit,
    private val complain: (String) -> Unit,
    /** The daemon cannot start, although somebody may wait for it. */
    private val excuse: suspend (String) -> Unit,
    /** If somebody has called since then, it was too late for the daemon to hear of it. In milliseconds. */
    private val recent: Long = 1_000,
    /** A daemon that crashes sooner than this does not get another try. */
    private val short: Long = 10_000,
) {
    private val wishes = Channel<Unit>(Channel.CONFLATED)

    @Volatile private var status = Status()

    /** When somebody has last called. */
    private var called = 0L

    /** Somebody needs the daemon. If nobody else is going to tell it what to do, it has to [go on][goOn]. */
    fun call(goOn: Boolean) {
        called = now()
        if (goOn) wishes.trySend(Unit)
    }

    /** Returns when nobody needs the daemon any more. */
    suspend fun run() {
        while (true) {
            val began = now()
            val reason = try {
                Session(withContext(Dispatchers.IO) { begin() }) { if (it is Message.NewStatus) hear(it.status) }.use {
                    it.greet()
                    stayWith(it)
                }
            } catch (e: IOException) {
                wishes.tryReceive()
                return excuse(e.message.orEmpty())
            }
            val wasOn = status.state != Status.State.Off
            note("xes2rayd has ended after ${now() - began} ms, was on: $wasOn. $reason")
            hear(Status())
            when {
                // It has crashed, and with it everything it knew.
                wasOn && now() - began > short -> wishes.trySend(Unit)
                wasOn -> return complain(reason)
                // It ends when nobody has called for a while.
                now() - called > recent -> return
            }
        }
    }

    /** Returns why the daemon has ended. */
    private suspend fun stayWith(session: Session): String = coroutineScope {
        val chores = launch {
            launch {
                try {
                    network.collect { session.ask("network", it) }
                } catch (_: IOException) {
                    // It is about to end.
                }
            }
            for (wish in wishes) {
                note("xes2rayd has to switch the proxy on")
                try {
                    session.ask("start", withContext(Dispatchers.IO) { plan() })
                } catch (e: IOException) {
                    complain(e.message.orEmpty())
                }
            }
        }
        session.end().message.orEmpty().also { chores.cancel() }
    }

    private fun hear(new: Status) {
        val old = status
        status = new
        if (new != old) show(new)
    }

    private fun now() = System.nanoTime() / 1_000_000
}
