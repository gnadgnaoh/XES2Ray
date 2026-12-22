package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.daemon.Message
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.Traffic
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.data.Store
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onCompletion
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

enum class Root {
    /** The app has not asked yet. */
    Unknown,
    Asking,
    Granted,
    Denied,

    /** There is no `su`, or it hides from this app. */
    Missing,
}

/** What the screens show about the proxy. */
data class ProxyState(
    val root: Root = Root.Unknown,
    /** Null until the daemon has said something. */
    val status: Status? = null,
    /** What the user has asked for and has not happened yet. */
    val wanted: Boolean? = null,
    /** Why the last wish or change did not come true. */
    val problem: String? = null,
) {
    val isOn: Boolean get() = status != null && status.state != Status.State.Off
}

/**
 * The app's side of xes2rayd. It talks to the daemon only while somebody looks, and passes on what the
 * user changes. Meant for the main thread, on which [scope] has to run, too.
 */
class Proxy(
    private val store: Store,
    private val scope: CoroutineScope,
    /** How long nothing has to change before the daemon hears about it, in milliseconds. */
    private val calm: Long = 700,
    /** How long to keep the conversation when nobody looks any more. */
    private val linger: Long = 5_000,
    private val call: () -> Partner,
) {
    private val current = MutableStateFlow(ProxyState())
    val state: StateFlow<ProxyState> = current.asStateFlow()

    private var session: Deferred<Session>? = null
    private var visitors = 0
    private var goodbye: Job? = null

    /** The daemon does one thing after the other. */
    private val turns = Mutex()

    /** Id of a plan that the daemon did not accept. */
    private var refused: String? = null

    private val lines = MutableSharedFlow<String>(extraBufferCapacity = 64, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    init {
        val plans = store.library.filterNotNull().map(Plan::of).distinctUntilChanged().flowOn(Dispatchers.Default)
        scope.launch {
            combine(plans, state.map { it.status }.distinctUntilChanged()) { plan, _ -> plan }.collectLatest { plan ->
                if (!isDue(plan)) return@collectLatest
                delay(calm)
                withContext(NonCancellable) { turns.withLock { if (isDue(plan)) attempt { follow(plan) } } }
            }
        }
    }

    /** Keeps in touch with the daemon until [leave]. */
    fun enter() {
        visitors++
        goodbye?.cancel()
        scope.launch { if (store.loaded().rooted) quietly { visit { session() } } }
    }

    fun leave() {
        if (--visitors > 0) return
        goodbye = scope.launch {
            delay(linger)
            quietly { session?.await()?.close() }
        }
    }

    fun switch(on: Boolean) {
        current.update { it.copy(wanted = on, problem = null) }
        scope.launch {
            turns.withLock {
                attempt {
                    if (on) follow(Plan.of(store.loaded())) else ask("stop")
                    // The answer comes before the news.
                    withTimeoutOrNull(calm) { state.first { it.isOn == on } }
                }
            }
            current.update { if (it.wanted == on) it.copy(wanted = null) else it }
        }
    }

    /** The user has read about the problem. */
    fun forget() = current.update { it.copy(problem = null, root = if (it.root == Root.Granted) it.root else Root.Unknown) }

    /** What went through since the proxy was switched on, once a second. */
    val traffic: Flow<Traffic> = flow {
        while (true) {
            quietly { session?.await()?.ask("traffic")?.let { emit(AppJson.decodeFromJsonElement<Traffic>(it)) } }
            delay(1000)
        }
    }

    /** Everything in the log, and then each new part. */
    val log: Flow<String> = lines
        .onSubscription { quietly { session?.await()?.let { emit(it.ask("log", json("follow" to true)).jsonPrimitive.content) } } }
        .onCompletion { withContext(NonCancellable) { quietly { session?.await()?.ask("log", json("follow" to false)) } } }

    /** Whether the daemon does something else than [plan], and has not refused to follow it. */
    private fun isDue(plan: Plan?): Boolean {
        val now = state.value
        if (session == null || !now.isOn || (plan != null && plan.id == refused)) return false
        if (now.status?.plan != plan?.id) return true
        if (refused != null) {
            // The user has taken back what the daemon did not like.
            refused = null
            forget()
        }
        return false
    }

    /** Has the daemon work as in [plan]. Without a server there is nothing to be on for. */
    private suspend fun follow(plan: Plan?) {
        try {
            if (plan == null) ask("stop") else ask("start", AppJson.encodeToJsonElement(plan).jsonObject)
        } catch (e: Refusal) {
            refused = plan?.id
            throw e
        }
        refused = null
        forget()
    }

    private suspend fun attempt(action: suspend () -> Unit) = try {
        action()
    } catch (e: IOException) {
        current.update { it.copy(problem = e.message.orEmpty()) }
    }

    private suspend fun quietly(action: suspend () -> Unit) = try {
        action()
    } catch (_: IOException) {
        // The state tells what there is to know.
    }

    private suspend fun ask(method: String, params: JsonObject = EmptyObject): JsonElement = visit { session().ask(method, params) }

    private suspend fun <T> visit(action: suspend () -> T): T {
        visitors++
        goodbye?.cancel()
        try {
            return action()
        } finally {
            leave()
        }
    }

    private suspend fun session(): Session = (session ?: begin()).await()

    /** Begins a conversation. */
    private fun begin(): Deferred<Session> {
        val ready = CompletableDeferred<Session>()
        session = ready
        scope.launch {
            val began = System.nanoTime()
            converse(ready)
            session = null
            // If the daemon has gone, somebody may still want to know how things are.
            if (System.nanoTime() - began < linger * 1_000_000) return@launch
            delay(calm)
            if (visitors > 0 && session == null) begin()
        }
        return ready
    }

    /** Talks to the daemon until one side ends that. */
    private suspend fun converse(ready: CompletableDeferred<Session>) {
        current.update { if (it.root == Root.Granted) it else it.copy(root = Root.Asking) }
        val partner = try {
            withContext(Dispatchers.IO) { call() }
        } catch (e: IOException) {
            return giveUp(ready, Root.Missing, e)
        }
        val greeting = CompletableDeferred<IOException?>()
        val end = CompletableDeferred<Unit>()
        val session = Session(partner, heard = { greeting.complete(hear(it)) }, ended = { greeting.complete(it); end.complete(Unit) })
        val failure = greeting.await()
        if (failure == null) {
            ready.complete(session)
            end.await()
        } else {
            giveUp(ready, if (failure is Refusal) Root.Granted else Root.Denied, failure)
        }
        session.close()
    }

    private fun giveUp(ready: CompletableDeferred<Session>, root: Root, why: IOException) {
        current.update { it.copy(root = root, problem = why.message) }
        // Next time the user has to ask for it.
        if (root != Root.Granted) store.change { it.copy(rooted = false) }
        ready.completeExceptionally(why)
    }

    /** Returns what is wrong if there is no daemon. */
    private fun hear(message: Message): IOException? {
        when (message) {
            is Message.NewStatus -> {
                current.update { it.copy(root = Root.Granted, status = message.status) }
                store.change { it.copy(rooted = true, on = message.status.state != Status.State.Off) }
            }
            is Message.NewLog -> lines.tryEmit(message.lines)
            is Message.Failure -> return Refusal(message.reason)
            else -> {}
        }
        return null
    }
}
