package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.daemon.Message
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.Traffic
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.data.Store
import io.github.gnadgnaoh.xes2ray.system.note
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
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.getAndUpdate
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

/** There is no daemon, and nobody has asked to start one. */
class Nobody : IOException("the proxy does not run")

/** Another mode is in use because the kernel cannot do this [mode]. The daemon says [why]. */
data class Replaced(val mode: Mode, val why: String)

/** Whether the daemon says in its [problem] that the kernel lacks something for the mode. */
fun kernelLacks(problem: String): Boolean = problem.startsWith("the kernel ") || problem.startsWith("this kernel ")

/** What the screens show about the proxy. */
data class ProxyState(
    val root: Root = Root.Unknown,
    /** Null until the daemon has said something. */
    val status: Status? = null,
    /** What the user has asked for and has not happened yet. */
    val wanted: Boolean? = null,
    /** Why the last wish or change did not come true. */
    val problem: String? = null,
    val replaced: Replaced? = null,
) {
    val isOn: Boolean get() = status != null && status.state != Status.State.Off

    /** What the switch shows. Until the daemon has said something, this goes by what the app has [remembered]. */
    fun shows(remembered: Boolean): Boolean = wanted ?: if (status == null) remembered else isOn
}

/**
 * The app's side of xes2rayd. It talks to the daemon only while somebody looks, and passes on what the
 * user changes. Meant for the main thread, on which [scope] has to run, too.
 */
class Proxy(
    private val store: Store,
    private val scope: CoroutineScope,
    /** What the daemon has to do, or null without a server. */
    private val planOf: (Library) -> Plan? = { Plan.of(it) },
    /** How long nothing has to change before the daemon hears about it, in milliseconds. */
    private val calm: Long = 700,
    /** How long to keep the conversation when nobody looks any more. */
    private val linger: Long = 5_000,
    /** How long a VPN may be gone before it counts as switched off, in milliseconds. */
    private val patience: Long = 5_000,
    /** Calls the daemon for this mode. If it does not have to start one, it may return null. */
    private val call: (Mode, start: Boolean) -> Partner?,
) {
    private val current = MutableStateFlow(ProxyState())
    val state: StateFlow<ProxyState> = current.asStateFlow()

    @Volatile private var session: Deferred<Session>? = null
    private var visitors = 0
    private var goodbye: Job? = null

    /** Finds out whether a VPN that was on comes back. */
    private var doubt: Job? = null

    /** The daemon does one thing after the other. */
    private val turns = Mutex()

    /** Id of a plan that the daemon did not accept. */
    private var refused: String? = null

    private val lines = MutableSharedFlow<Message.NewLog>(extraBufferCapacity = 64, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    init {
        scope.launch { state.collect { note("$it") } }
        val plans = store.library.filterNotNull().map(planOf).distinctUntilChanged().flowOn(Dispatchers.Default)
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
        scope.launch { look() }
    }

    /** Finds out how things are. Nobody is asked for root before the user wants the proxy. */
    suspend fun look() {
        val library = store.loaded()
        if (library.rooted || !library.settings.mode.needsRoot) quietly { visit { session() } }
        // Android may stop this process as soon as nobody waits any more.
        doubt?.join()
    }

    fun leave() {
        if (--visitors > 0) return
        goodbye = scope.launch {
            delay(linger)
            hangUp()
        }
    }

    fun switch(on: Boolean) {
        scope.launch { turn(on) }
    }

    private suspend fun turn(on: Boolean) {
        note("the proxy has to be ${if (on) "on" else "off"}")
        current.update { it.copy(wanted = on, problem = null, replaced = null) }
        turns.withLock {
            attempt {
                if (on) start() else follow(null)
                // The answer comes before the news.
                withTimeoutOrNull(calm) { state.first { it.isOn == on } }
            }
        }
        current.update { if (it.wanted == on) it.copy(wanted = null) else it }
    }

    /** If the kernel cannot do the mode, one takes its place that needs less. */
    private suspend fun start() {
        val wanted = store.loaded().settings.mode
        var why: IOException? = null
        var mode: Mode? = wanted
        while (mode != null) {
            try {
                follow(planOf(store.loaded()))
                why?.let { reason -> current.update { it.copy(replaced = Replaced(wanted, reason.message.orEmpty())) } }
                return
            } catch (e: IOException) {
                why = why ?: e
                mode = mode.simpler.takeIf { e is Refusal && kernelLacks(e.message.orEmpty()) }
                note("this does not work: ${e.message}. Next: $mode")
                change(mode ?: wanted)
            }
        }
        throw why!!
    }

    private suspend fun change(mode: Mode) = store.change { it.copy(settings = it.settings.copy(mode = mode)) }

    /**
     * Changes the mode, and switches the proxy on if it was on before or if [on] says so. With root and
     * without it there are different daemons, of which only one can be on.
     */
    fun use(mode: Mode, on: Boolean = false) {
        note("the mode has to be $mode, and then the proxy on: $on")
        scope.launch {
            val before = store.loaded()
            val moves = before.settings.mode.needsRoot != mode.needsRoot
            val wasOn = if (state.value.status == null) before.on else state.value.isOn
            if (moves) {
                if (wasOn) turn(false)
                // It says why it goes on.
                if (state.value.isOn) return@launch
                hangUp()
                current.value = ProxyState()
            }
            change(mode)
            if (on || (moves && wasOn)) turn(true) else if (moves) look()
        }
    }

    /** Changes the core, and switches the proxy on if the other one could not do that. */
    fun use(core: Core) {
        note("the core has to be $core")
        scope.launch {
            store.loaded()
            store.change { it.copy(settings = it.settings.copy(core = core)) }
            if (!state.value.isOn) turn(true)
        }
    }

    /** The user has read about the problem. */
    fun forget() = current.update {
        it.copy(problem = null, replaced = null, root = if (it.root == Root.Granted) it.root else Root.Unknown)
    }

    /** What went through since the proxy was switched on, once a second. */
    val traffic: Flow<Traffic> = flow {
        while (true) {
            quietly { session?.await()?.ask("traffic")?.let { emit(AppJson.decodeFromJsonElement<Traffic>(it)) } }
            delay(1000)
        }
    }

    /** Everything in the log of the core or in that of the daemon, and then each new part. */
    fun log(ofCore: Boolean): Flow<String> {
        val method = if (ofCore) "core" else "log"
        return lines
            .onSubscription {
                quietly { session?.await()?.let { emit(Message.NewLog(it.ask(method, json("follow" to true)).jsonPrimitive.content, ofCore)) } }
            }
            .onCompletion { withContext(NonCancellable) { quietly { session?.await()?.ask(method, json("follow" to false)) } } }
            .filter { it.ofCore == ofCore }
            .map { it.lines }
    }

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
            if (plan == null) ask("stop") else ask("start", AppJson.encodeToJsonElement(plan).jsonObject, start = true)
        } catch (e: Nobody) {
            // To be off nobody is needed.
            if (plan != null) throw e
        } catch (e: Refusal) {
            refused = plan?.id
            throw e
        }
        if (plan == null) store.change { it.copy(on = false) }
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

    private suspend fun ask(method: String, params: JsonObject = EmptyObject, start: Boolean = false): JsonElement =
        visit { session(start).ask(method, params) }

    private suspend fun <T> visit(action: suspend () -> T): T {
        visitors++
        goodbye?.cancel()
        try {
            return action()
        } finally {
            leave()
        }
    }

    private suspend fun session(start: Boolean = false): Session {
        try {
            return (session ?: begin(start)).await()
        } catch (e: Nobody) {
            if (!start) throw e
        }
        // Somebody has only looked whether there is a daemon, or it was about to end.
        return begin(start = true).await()
    }

    /** Ends the conversation. What still comes from it does not count any more. */
    private fun hangUp() {
        val old = session ?: return
        session = null
        scope.launch { quietly { old.await().close() } }
    }

    /** Begins a conversation. */
    private fun begin(start: Boolean): Deferred<Session> {
        val ready = CompletableDeferred<Session>()
        session = ready
        scope.launch {
            val began = System.nanoTime()
            converse(ready, store.loaded().settings.mode, start)
            if (session !== ready) return@launch
            session = null
            // If the daemon has gone, somebody may still want to know how things are.
            if (System.nanoTime() - began < linger * 1_000_000) return@launch
            delay(calm)
            if (visitors > 0 && session == null) begin(start = false)
        }
        return ready
    }

    /** Talks to the daemon until one side ends that. */
    private suspend fun converse(ready: CompletableDeferred<Session>, mode: Mode, start: Boolean) {
        note("looks for xes2rayd in the mode $mode, and starts it: ${start || mode.needsRoot}")
        if (mode.needsRoot) current.update { if (it.root == Root.Granted) it else it.copy(root = Root.Asking) }
        val partner = try {
            withContext(Dispatchers.IO) { call(mode, start) } ?: throw Nobody()
        } catch (e: IOException) {
            return giveUp(ready, mode, Root.Missing, e)
        }
        Session(partner) { if (session === ready) hear(it, mode) }.use {
            try {
                it.greet()
            } catch (e: IOException) {
                val why = if (mode.needsRoot || e is Refusal) e else Nobody()
                return giveUp(ready, mode, if (e is Refusal) Root.Granted else Root.Denied, why)
            }
            ready.complete(it)
            note("no longer talks with xes2rayd: ${it.end().message}")
        }
        // With root it may go on without us.
        if (!mode.needsRoot && session === ready) isOff()
    }

    private fun giveUp(ready: CompletableDeferred<Session>, mode: Mode, root: Root, why: IOException) {
        note("xes2rayd does not answer, root is $root: ${why.message}")
        if (mode.needsRoot) {
            current.update { it.copy(root = root, problem = why.message) }
            // Next time the user has to ask for it.
            if (root != Root.Granted) store.change { it.copy(rooted = false) }
        } else {
            isOff()
            if (why !is Nobody) current.update { it.copy(problem = why.message) }
        }
        ready.completeExceptionally(why)
    }

    /** The daemon of a VPN is gone, and with it the VPN. */
    private fun isOff() {
        current.update { it.copy(status = Status()) }
        doubt()
    }

    /**
     * There is no VPN, but nobody has switched it off here. After a crash the service brings it back, and while
     * the app is replaced this process does not get far. So the app remembers for a while that it was on.
     */
    private fun doubt() {
        scope.launch {
            if (!store.loaded().on || doubt?.isActive == true) return@launch
            note("the VPN is gone, and may come back")
            doubt = launch {
                delay(patience)
                quietly { visit { session() } }
                note("the VPN is back: ${state.value.isOn}")
                store.change { it.copy(on = state.value.isOn) }
            }
        }
    }

    private fun hear(message: Message, mode: Mode) {
        when (message) {
            is Message.NewStatus -> {
                val before = current.getAndUpdate { it.copy(root = if (mode.needsRoot) Root.Granted else it.root, status = message.status) }
                val isOn = message.status.state != Status.State.Off
                // A new daemon says that it is off before the service tells it what to do.
                if (isOn || before.isOn || mode.needsRoot) store.change { it.copy(rooted = it.rooted || mode.needsRoot, on = isOn) } else doubt()
            }
            is Message.NewLog -> lines.tryEmit(message)
            else -> {}
        }
    }
}
