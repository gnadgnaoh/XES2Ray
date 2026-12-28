package io.github.gnadgnaoh.xes2ray.core.model

import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.link.Imported
import io.github.gnadgnaoh.xes2ray.core.schema.Checks
import io.github.gnadgnaoh.xes2ray.core.schema.Problem
import io.github.gnadgnaoh.xes2ray.core.schema.problemsOf
import io.github.gnadgnaoh.xes2ray.core.text
import java.security.SecureRandom
import kotlinx.serialization.Serializable

/** A web address that lists servers. */
@Serializable
data class Subscription(
    val id: String,
    val name: String,
    val url: String,
    /** When its servers were last read, in milliseconds since 1970. */
    val updated: Long = 0,
    /** Bytes, as the provider counts them. */
    val used: Long? = null,
    val total: Long? = null,
    /** When it ends, in milliseconds since 1970. */
    val ends: Long? = null,
)

/** Everything the app remembers. Each change makes a new one. */
@Serializable
data class Library(
    val servers: List<Server> = emptyList(),
    /** Id of the server in use. */
    val selected: String? = null,
    val subscriptions: List<Subscription> = emptyList(),
    /** What came out of the last try of each server, by its id. */
    val checks: Map<String, Check> = emptyMap(),
    val settings: Settings = Settings(),
    /** Whether the proxy is switched on, as far as the app knows. */
    val on: Boolean = false,
    /** Whether the app has been allowed to be root. From then on it may ask for that by itself. */
    val rooted: Boolean = false,
) {
    /** The server in use. */
    val server: Server? get() = servers.find { it.id == selected }

    /**
     * Those that take its place while it does not work, the best one first. The user puts them in order. One
     * that has failed when it was tried may still work in another network.
     */
    val standIns: List<Server> get() = standInsFor(selected)

    /** The same for the server with this [id]. */
    fun standInsFor(id: String?): List<Server> {
        if (!settings.standIns) return emptyList()
        val others = servers.filter { it.id != id && it.standsIn }.sortedBy { checks[it.id]?.problem != null }
        return others.asSequence().filter { problemsOf(it.outbound).all(Problem::isWarning) }.take(MOST_STAND_INS).toList()
    }

    /** Every server that may be used without anybody asking for it. */
    val inUse: List<Server>
        get() {
            val special = settings.specials.mapNotNull { special -> servers.find { it.id == special.server } }
            return (listOfNotNull(server) + standIns + special).distinctBy { it.id }
        }

    /** Whether the way to [server] begins in the local network, as far as the address that is reached first tells. */
    fun isNearby(server: Server): Boolean {
        val first = generateSequence(server) { one -> servers.find { it.id == one.via } }.take(servers.size + 1).last()
        return first.outbound.text("settings.address")?.let(Checks::isNearby) ?: false
    }

    /** With servers that were imported, except for those that are there already. */
    fun plus(imported: List<Imported>): Library {
        val known = servers.map { it.outbound }.toSet()
        val new = imported.distinctBy { it.outbound }.filter { it.outbound !in known }.map(::serverOf)
        return copy(servers = servers + new, selected = selected ?: new.firstOrNull()?.id)
    }

    /** With [server] instead of the one with the same id, or as a new one. */
    fun plus(server: Server): Library {
        val old = servers.find { it.id == server.id }
        return copy(
            servers = if (old == null) servers + server else servers.map { if (it.id == server.id) server else it },
            selected = selected ?: server.id,
            checks = if (old?.outbound == server.outbound && old.via == server.via) checks else checks - server.id,
        )
    }

    fun minus(ids: Set<String>): Library {
        val left = servers.filter { it.id !in ids }.map { if (it.via in ids) it.copy(via = null) else it }
        return copy(servers = left, checks = checks - ids).withSelection(servers.indexOfFirst { it.id == selected })
    }

    /** With [subscription] as it is now, and [imported] as all of its servers. */
    fun plus(subscription: Subscription, imported: List<Imported>): Library {
        val old = servers.filter { it.subscription == subscription.id }
        val left = old.toMutableList()
        // The same server keeps its id, and with it everything the user has done with it.
        val same = imported.map { new ->
            (left.find { it.outbound == new.outbound } ?: left.find { it.name == new.name })?.also(left::remove)
        }
        val new = imported.zip(same) { new, before ->
            before?.copy(name = new.name, outbound = new.outbound, extras = new.extras) ?: serverOf(new).copy(subscription = subscription.id)
        }
        val at = servers.indexOfFirst { it.subscription == subscription.id }.takeIf { it >= 0 } ?: servers.size
        val others = servers.filter { it.subscription != subscription.id }
        val gone = left.map { it.id }.toSet()
        return copy(
            servers = (others.take(at) + new + others.drop(at)).map { if (it.via in gone) it.copy(via = null) else it },
            subscriptions = if (subscriptions.any { it.id == subscription.id }) {
                subscriptions.map { if (it.id == subscription.id) subscription else it }
            } else {
                subscriptions + subscription
            },
            checks = checks - gone,
        ).withSelection(at)
    }

    /** Without [subscription] and its servers. */
    fun minus(subscription: Subscription): Library =
        minus(servers.filter { it.subscription == subscription.id }.map { it.id }.toSet()).copy(subscriptions = subscriptions - subscription)

    /** If the selected server is gone, the one at [index] takes its place. */
    private fun withSelection(index: Int): Library =
        if (server != null) this else copy(selected = (servers.getOrNull(index) ?: servers.lastOrNull())?.id)

    private fun serverOf(imported: Imported) = Server(newId(), imported.name, imported.outbound, extras = imported.extras)
}

/** When none of them answers it takes a second for each to find that out. */
private const val MOST_STAND_INS = 8

/** A short name that nothing else has. */
fun newId(): String {
    val random = SecureRandom()
    return String(CharArray(10) { "abcdefghijkmnpqrstuvwxyz23456789"[random.nextInt(32)] })
}
