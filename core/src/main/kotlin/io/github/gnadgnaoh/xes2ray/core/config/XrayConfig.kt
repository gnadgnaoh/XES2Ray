package io.github.gnadgnaoh.xes2ray.core.config

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.inUse
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.schema.Checks
import io.github.gnadgnaoh.xes2ray.core.schema.strings
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** How traffic enters Xray. */
sealed interface Entry {
    /** Transparent sockets on both loopback addresses, fed by TPROXY rules. */
    class Tproxy(val port: Int) : Entry
}

/** Builds complete Xray configs. */
class XrayConfig(
    private val settings: Settings,
    private val entry: Entry,
    /** Path of the Unix socket for Xray's API. */
    private val apiSocket: String,
    /** Whether apps get IPv6 through the proxy. */
    private val ipv6: Boolean,
) {
    /** Config that sends everything to [server]. [all] is searched for the servers it goes through. */
    fun of(server: Server, all: List<Server> = emptyList()): JsonObject {
        val route = route(server, all)
        val serverDomains = route.mapNotNull { it.outbound.text("settings.address") } +
            route.mapNotNull { it.outbound.text("$DOWNLOAD.address") }
        val local = serverDomains.filterNot(Checks::isIp).distinct().map { "full:$it" }
        val direct = settings.rules.filter { it.enabled && it.to == Route.Direct }.flatMap(Rule::domains)
        return json(
            "log" to json("access" to "none", "loglevel" to settings.logLevel.name.lowercase(), "dnsLog" to false),
            "api" to json("tag" to "api", "listen" to apiSocket, "services" to listOf("HandlerService", "RoutingService", "StatsService")),
            "stats" to EmptyObject,
            "policy" to json("system" to json("statsOutboundUplink" to true, "statsOutboundDownlink" to true)),
            "dns" to dns(local + direct),
            "inbounds" to inbounds(),
            "outbounds" to outbounds(route) + fixedOutbounds(local + direct),
            "routing" to routing(server),
        )
    }

    /** Outbounds for [server] alone, to swap servers while Xray keeps running. */
    fun outboundsOf(server: Server, all: List<Server> = emptyList()): List<JsonObject> = outbounds(route(server, all))

    /** Whether apps have to use TCP instead of QUIC while connected through [server]. */
    fun blocksQuic(server: Server): Boolean = when (settings.quic) {
        Auto.On -> false
        Auto.Off -> true
        Auto.Auto -> !usesUdp(server.outbound)
    }

    /** The server and those it goes through, nearest to the destination first. */
    private fun route(server: Server, all: List<Server>): List<Server> {
        val route = mutableListOf(server)
        while (true) {
            val next = all.find { it.id == route.last().via } ?: return route
            if (route.any { it.id == next.id }) return route
            route += next
        }
    }

    private fun outbounds(route: List<Server>): List<JsonObject> = route.mapIndexed { i, server ->
        val tagged = server.outbound.setting("tag", if (i == 0) proxyTag(server) else hopTag(server))
        val next = route.getOrNull(i + 1)
        complete(if (next == null) tagged else dialedBy(tagged, hopTag(next)))
    }

    private fun dialedBy(outbound: JsonObject, tag: String): JsonObject {
        val out = outbound.setting("streamSettings.sockopt.dialerProxy", tag)
        return if (out.obj(DOWNLOAD) == null) out else out.setting("$DOWNLOAD.sockopt.dialerProxy", tag)
    }

    private fun fixedOutbounds(local: List<String>): List<JsonObject> = listOf(
        json("tag" to DIRECT, "protocol" to "freedom"),
        json("tag" to BLOCK, "protocol" to "blackhole"),
        json(
            "tag" to DNS, "protocol" to "dns",
            "settings" to json(
                "rules" to listOfNotNull(
                    // Asked straight at the DNS server the system chose. The proxy's own domain must never
                    // depend on the proxy, and names of the local network are known only there.
                    json("action" to "direct", "domain" to local + LOCAL_NAMES),
                    json("action" to "hijack", "qType" to "1,28"),
                    // Without HTTPS and SVCB records apps do not try QUIC or ECH first.
                    json("action" to "return", "qType" to "64-65"),
                    json("action" to "direct"),
                ),
            ),
        ),
    )

    private fun inbounds(): List<JsonObject> = when (entry) {
        is Entry.Tproxy -> listOf("127.0.0.1", "::1").map { address ->
            json(
                "tag" to if (address == "::1") "tproxy6" else "tproxy4",
                "listen" to address, "port" to entry.port, "protocol" to "tunnel",
                "settings" to json("allowedNetwork" to "tcp,udp", "followRedirect" to true),
                "sniffing" to json("enabled" to true, "destOverride" to listOf("http", "tls", "quic")),
                "streamSettings" to json("sockopt" to json("tproxy" to "tproxy")),
            )
        }
    }

    private fun dns(local: List<String>): JsonObject {
        val remote = settings.dns.remote.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        val direct = settings.dns.direct.ifEmpty { "localhost" }
        return json(
            "tag" to DNS_QUERIES,
            "hosts" to settings.dns.hosts.takeIf { it.isNotEmpty() },
            "servers" to listOfNotNull(
                local.takeIf { it.isNotEmpty() }?.let {
                    json("address" to direct, "domains" to it, "skipFallback" to true, "finalQuery" to true, "tag" to DNS_DIRECT)
                },
            ) + remote.map { json("address" to it, "timeoutMs" to 3000) },
            "queryStrategy" to if (ipv6) "UseIP" else "UseIPv4",
            "serveStale" to true,
            "serveExpiredTTL" to 86400,
        )
    }

    private fun routing(server: Server): JsonObject {
        val inbounds = inbounds().map { it.getValue("tag") }
        val rules = buildList {
            add(rule(DIRECT, "inboundTag" to listOf(DNS_DIRECT)))
            add(json("inboundTag" to listOf(DNS_QUERIES), "balancerTag" to PROXY))
            add(rule(DNS, "inboundTag" to inbounds, "port" to 53))
            // Android tries DNS over TLS at the address of the network's DNS server first. Turned away
            // here it falls back to port 53. A connection with a name is one the user has set up.
            add(json("inboundTag" to inbounds, "port" to 853, "domain" to listOf("regexp:."), "balancerTag" to PROXY))
            add(rule(BLOCK, "inboundTag" to inbounds, "port" to 853))
            if (blocksQuic(server)) add(rule(BLOCK, "network" to "udp", "port" to 443))
            if (settings.pushDirect) add(rule(DIRECT, "network" to "tcp", "port" to PUSH_PORTS))
            for (rule in settings.rules) if (rule.enabled) add(custom(rule))
            add(json("network" to "tcp,udp", "balancerTag" to PROXY))
        }
        return json(
            // Rules with addresses need them for connections known by name. The answer is in the DNS cache.
            "domainStrategy" to if (settings.rules.any { it.enabled && it.ips.isNotEmpty() }) "IPIfNonMatch" else "AsIs",
            "balancers" to listOf(json("tag" to PROXY, "selector" to listOf(PROXY_PREFIX))),
            "rules" to rules,
        )
    }

    private fun custom(rule: Rule): JsonObject {
        val target = when (rule.to) {
            Route.Proxy -> "balancerTag" to PROXY
            Route.Direct -> "outboundTag" to DIRECT
            Route.Block -> "outboundTag" to BLOCK
        }
        return json(
            target,
            "domain" to rule.domains.takeIf { it.isNotEmpty() },
            "ip" to rule.ips.takeIf { it.isNotEmpty() },
            "port" to rule.ports.takeIf { it.isNotEmpty() },
            "network" to rule.network.takeIf { it.isNotEmpty() },
        )
    }

    private fun rule(outbound: String, vararg conditions: Pair<String, Any?>) = json("outboundTag" to outbound, *conditions)

    companion object {
        /** Tags of the outbounds that the balancer picks from. */
        const val PROXY_PREFIX = "px-"
        const val PROXY = "proxy"
        const val DIRECT = "direct"
        const val BLOCK = "block"
        const val DNS = "dns"
        const val PUSH_PORTS = "5228-5230"

        private const val DNS_QUERIES = "dns-remote"
        private const val DNS_DIRECT = "dns-direct"
        private const val DOWNLOAD = "streamSettings.xhttpSettings.downloadSettings"
        private val LOCAL_NAMES = listOf("domain:local", "domain:lan", "domain:home.arpa", "domain:in-addr.arpa", "domain:ip6.arpa", "regexp:^[^.]+$")

        fun proxyTag(server: Server) = PROXY_PREFIX + server.id

        private fun hopTag(server: Server) = "hop-" + server.id
    }
}

/** Whether the connection to the server runs over UDP. */
fun usesUdp(outbound: JsonObject): Boolean = when (outbound.text("streamSettings.network")) {
    "kcp", "hysteria" -> true
    "xhttp" -> outbound.at("streamSettings.tlsSettings.alpn")?.let(::strings) == listOf("h3")
    else -> false
}

/** [outbound] with what Xray insists on, and without settings that are not in use. */
internal fun complete(outbound: JsonObject): JsonObject {
    var out = inUse(outbound)
    if (out.text("protocol") == "vless" && out.text("settings.encryption") == null) out = out.setting("settings.encryption", "none")
    if (out.text("streamSettings.network") == "hysteria") out = out.setting("streamSettings.hysteriaSettings.version", JsonPrimitive(2))
    return out
}
