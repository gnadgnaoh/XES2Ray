package io.github.gnadgnaoh.xes2ray

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.XrayProgram
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.link.readServers
import io.github.gnadgnaoh.xes2ray.core.link.webAddress
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.newId
import io.github.gnadgnaoh.xes2ray.data.News
import io.github.gnadgnaoh.xes2ray.data.Store
import io.github.gnadgnaoh.xes2ray.data.Subscriptions
import io.github.gnadgnaoh.xes2ray.proxy.Checks
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.proxy.Proxy
import io.github.gnadgnaoh.xes2ray.system.note
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow

/** Everything behind the screens. [files] and [cache] are directories of the app. */
class Model(
    files: File,
    cache: File,
    val xray: XrayProgram,
    val scope: CoroutineScope,
    /** Whom to ask for names without the proxy. If there is nobody, that is Android. */
    resolvers: () -> List<String> = { emptyList() },
    /** What the daemon has to do on this phone, or null without a server. */
    planOf: (Library) -> Plan? = { Plan.of(it) },
    /** Calls the daemon of a VPN. If there is none, it is started or this returns null. */
    private val vpn: (start: Boolean) -> Partner?,
    /** Runs xes2rayd as root with this argument. */
    val daemon: (String) -> Partner,
) {
    val store = Store(files, scope)
    val proxy = Proxy(store, scope, planOf) { mode, start -> if (mode.needsRoot) daemon("ctl") else vpn(start) }
    val checks = Checks(store, scope, xray, cache, resolvers)
    val subscriptions = Subscriptions(store, scope, "XES2Ray/${BuildConfig.VERSION_NAME}", ::tell)

    private val current = MutableSharedFlow<News>(extraBufferCapacity = 8)
    val news: SharedFlow<News> = current.asSharedFlow()

    fun tell(news: News) {
        note("the user hears: ${news.text.en} ${news.details.map { it.en }}")
        current.tryEmit(news)
    }

    /** Takes servers or the address of a subscription from [text]. */
    fun add(text: String) {
        webAddress(text)?.let { return subscriptions.add(it) }
        val found = readServers(text)
        val before = store.library.value ?: return
        val after = before.plus(found.servers)
        store.change { it.plus(found.servers) }
        val new = after.servers.drop(before.servers.size)
        // Whoever adds a link wants to know whether it is any good.
        if (new.size <= FEW) checks.start(new.map { it.id })
        val details = found.servers.flatMap { it.notes }.distinct() + found.failures
        tell(
            when {
                new.size == 1 -> News(Text("Added ${new.single().name}", "Đã thêm ${new.single().name}"), details)
                new.isNotEmpty() -> News(Text("Added ${new.size} servers", "Đã thêm ${new.size} máy chủ"), details)
                found.servers.isNotEmpty() -> News(Text("Already in the list", "Đã có trong danh sách"))
                else -> News(Text("There is no server in this text", "Không thấy máy chủ nào trong nội dung này"), found.failures)
            },
        )
    }

    /** A copy to try something with. */
    fun duplicate(server: Server) = store.change {
        val copy = server.copy(id = newId(), subscription = null)
        val at = it.servers.indexOfFirst { each -> each.id == server.id }
        it.copy(servers = it.servers.take(at + 1) + copy + it.servers.drop(at + 1))
    }

    fun delete(ids: Set<String>) = undoable(Text("Deleted", "Đã xóa")) { it.minus(ids) }

    /** The user can take back what [change] does. */
    fun undoable(what: Text, change: (Library) -> Library) {
        val before = store.library.value ?: return
        store.change(change)
        tell(News(what, undo = { store.change { before.copy(settings = it.settings, on = it.on, rooted = it.rooted) } }))
    }

    private companion object {
        const val FEW = 20
    }
}
