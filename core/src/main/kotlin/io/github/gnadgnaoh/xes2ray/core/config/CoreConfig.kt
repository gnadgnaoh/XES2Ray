package io.github.gnadgnaoh.xes2ray.core.config

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.inUse
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.schema.Checks
import io.github.gnadgnaoh.xes2ray.core.schema.sharesConnections
import io.github.gnadgnaoh.xes2ray.core.schema.strings
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Builds the configs of the core, in the format of Xray. They are complete but for what only the daemon knows:
 * it fills in the ports at which connections arrive, and the marks of sockets.
 */
class CoreConfig(
    private val settings: Settings,
    /** All servers of the user, to find those that others go through. */
    private val servers: List<Server>,
    /** Whether apps get IPv6 through the proxy. */
    private val ipv6: Boolean,
) {
    /**
     * Config that sends everything to [server], or to one of the [standIns] while it does not work. With
     * other servers only the outbounds with [SERVER] and [HOP] in their tags differ, so that the daemon can
     * change them while the core goes on running.
     */
    fun of(server: Server, standIns: List<Server> = emptyList()): JsonObject {
        val names = namesForNetwork(servers + server)
        val all = listOf(server) + standIns
        // Then the log also tells about each connection and each name.
        val everything = settings.logLevel == LogLevel.Debug
        return json(
            "log" to json("access" to if (everything) "" else "none", "loglevel" to settings.logLevel.name.lowercase(), "dnsLog" to everything),
            "api" to json("tag" to "api", "listen" to socket("api.sock"), "services" to listOf("HandlerService", "RoutingService")),
            "metrics" to json("tag" to METRICS),
            "stats" to EmptyObject,
            "policy" to json(
                "levels" to json(
                    // Apps that wait for messages send something every few minutes, some only twice an hour.
                    "0" to json("connIdle" to 1800),
                    // Each question comes from a port of its own. After this time Android asks again.
                    "$QUESTIONS" to json("connIdle" to 5),
                ),
                "system" to json("statsOutboundUplink" to true, "statsOutboundDownlink" to true),
            ),
            "dns" to dns(names),
            "inbounds" to entrances() + metrics(),
            "outbounds" to all.flatMap { outbounds(route(it)) }.distinctBy { it.text("tag") } + fixedOutbounds(names),
            "routing" to routing(all),
        )
    }

    /**
     * Config for trying [servers], each in the way in which it would be used. What comes in at the Unix
     * socket [door] goes through the one whose id is the name of the user. If there are [resolvers],
     * these DNS servers take the place of Android.
     */
    fun forChecks(servers: List<Server>, door: String, resolvers: List<String> = emptyList()): JsonObject = json(
        "log" to json("access" to "none", "loglevel" to "info"),
        "dns" to json("servers" to dnsForChecks(resolvers.take(3).ifEmpty { listOf(ANDROID) })),
        "inbounds" to listOf(
            json(
                "listen" to "$door,0600", "protocol" to "http",
                "settings" to json("accounts" to servers.map { json("user" to it.id, "pass" to it.id) }),
            ),
        ),
        "outbounds" to servers.flatMap { outbounds(route(it)) }.distinctBy { it.text("tag") } + json("tag" to DIRECT, "protocol" to "freedom"),
        "routing" to json(
            "rules" to listOf(rule(DIRECT, "inboundTag" to listOf(DNS_DIRECT))) + servers.map { rule(tagOf(it), "user" to listOf(it.id)) },
        ),
    )

    /** Whether apps may use QUIC through [server]. If it is reached over TCP, that takes ten times the work. */
    fun allowsQuic(server: Server): Boolean = settings.quic.or(
        !dropsQuic(server.outbound) &&
            route(server).all { usesUdp(it.outbound, "streamSettings") && (it.outbound.obj(DOWNLOAD) == null || usesUdp(it.outbound, DOWNLOAD)) },
    )

    /** The server and those it goes through, nearest to the destination first. */
    private fun route(server: Server): List<Server> {
        val route = mutableListOf(server)
        while (true) {
            val next = servers.find { it.id == route.last().via } ?: return route
            if (route.any { it.id == next.id }) return route
            route += next
        }
    }

    private fun outbounds(route: List<Server>): List<JsonObject> = route.mapIndexed { i, server ->
        val tagged = server.outbound.setting("tag", if (i == 0) tagOf(server) else HOP + server.id)
        val next = route.getOrNull(i + 1)
        forPhones(complete(if (next == null) tagged else dialedBy(tagged, HOP + next.id)))
    }

    private fun dialedBy(outbound: JsonObject, tag: String): JsonObject {
        val out = outbound.setting("streamSettings.sockopt.dialerProxy", tag)
        return if (out.obj(DOWNLOAD) == null) out else out.setting("$DOWNLOAD.sockopt.dialerProxy", tag)
    }

    private fun fixedOutbounds(names: List<String>): List<JsonObject> = listOf(
        json(
            "tag" to DIRECT, "protocol" to "freedom",
            "streamSettings" to json("sockopt" to json("tcpKeepAliveIdle" to 240, "tcpKeepAliveInterval" to 60, "tcpUserTimeout" to 30_000)),
        ),
        json("tag" to BLOCK, "protocol" to "freedom", "settings" to json("firewall" to listOf(json("action" to "block", "delay" to 0)))),
        // Goes on for 30 to 90 seconds. Only the first packets of QUIC tell which name it is about, so
        // later ones would get through if the core looked at them anew.
        json("tag" to BLOCK_UDP, "protocol" to "freedom", "settings" to json("firewall" to listOf(json("action" to "block")))),
    ) + if (vpn) answersInVpn() else listOf(answers(names))

    /** Answers questions about names in place of the DNS server that was asked. */
    private fun answers(names: List<String>): JsonObject {
        // A name alone would mean all that contain it here, but only this one among the hosts.
        val hosts = settings.dns.hosts.keys.map { if (':' in it) it else "full:$it" }
        val rules = listOfNotNull(
            json("action" to "hijack", "qType" to "1,28", "domain" to hosts).takeIf { hosts.isNotEmpty() },
            // Only that server knows them. The core would ask Android, which would ask the core.
            json("action" to "direct", "domain" to names + LOCAL_NAMES),
        )
        return json("tag" to DNS, "protocol" to "dns", "settings" to json("userLevel" to QUESTIONS, "rules" to listOf(NO_HINTS) + rules + ANSWERS))
    }

    /** A VPN has no other DNS server. What the core does not answer by itself goes through the proxy. */
    private fun answersInVpn(): List<JsonObject> {
        val server = remoteDns.firstNotNullOfOrNull(::addressOf) ?: USUAL_DNS.firstNotNullOf(::addressOf)
        return listOf(
            json(
                "tag" to DNS, "protocol" to "dns",
                "settings" to json("userLevel" to QUESTIONS, "rewriteAddress" to server, "rules" to listOf(NO_HINTS) + ANSWERS),
                "streamSettings" to json("sockopt" to json("dialerProxy" to DNS_LOOP)),
            ),
            json("tag" to DNS_LOOP, "protocol" to "loopback", "settings" to json("inboundTag" to DNS_REMOTE)),
        )
    }

    private fun entrances(): List<JsonObject> {
        val sniffing = json("enabled" to true, "destOverride" to listOf("http", "tls", "quic"))
        fun handedOver(tag: String, address: String, networks: String, way: String = "tproxy") = json(
            "tag" to tag, "listen" to address, "port" to 1, "protocol" to "tunnel",
            "settings" to json("allowedNetwork" to networks, "followRedirect" to true),
            "sniffing" to sniffing.takeIf { !tag.startsWith("dns") },
            "streamSettings" to json("sockopt" to json("tproxy" to way)),
        )
        fun transparent(version: String, address: String, networks: String = "tcp,udp") =
            listOf(handedOver("tproxy$version", address, networks), handedOver("dns$version", address, "udp"))
        return when (settings.mode) {
            Mode.Tproxy -> transparent("4", "127.0.0.1") + transparent("6", "::1")
            // Clients of the hotspot are sent to the address that the phone has there.
            Mode.Redirect -> listOf(handedOver("redirect4", if (settings.hotspot) "0.0.0.0" else "127.0.0.1", "tcp", "redirect")) +
                transparent("4", "127.0.0.1", "udp") + transparent("6", "::1")
            // The daemon tells the core where the packets are.
            Mode.Tun, Mode.Vpn -> listOf(json("tag" to "tun", "protocol" to "tun", "settings" to json(), "sniffing" to sniffing))
            Mode.Bpf2socks -> listOf(
                json(
                    "tag" to "socks", "listen" to "127.0.0.1", "port" to 1, "protocol" to "socks",
                    "settings" to json("auth" to "noauth", "udp" to true), "sniffing" to sniffing,
                ),
            )
        }
    }

    private fun metrics() = json(
        "tag" to METRICS_DOOR, "listen" to socket("metrics.sock"), "protocol" to "tunnel",
        "settings" to json("allowedNetwork" to "tcp", "rewriteAddress" to "127.0.0.1", "rewritePort" to 80),
    )

    private fun dns(names: List<String>): JsonObject = json(
        "tag" to DNS_REMOTE,
        "hosts" to settings.dns.hosts.takeIf { it.isNotEmpty() },
        "servers" to listOf(dnsOfNetwork to names, ANDROID to nameOf(dnsOfNetwork) + LOCAL_NAMES).map { (server, names) ->
            JsonObject(asksNetwork(server) + json("domains" to names, "skipFallback" to true, "finalQuery" to true))
        } +
            remoteDns.map { json("address" to it, "timeoutMs" to 3000, "queryStrategy" to "UseIPv4".takeIf { !ipv6 }) },
        "serveStale" to true,
        "serveExpiredTTL" to 86400,
    )

    /** The DNS servers that are asked through the proxy. */
    private val remoteDns get() = settings.dns.remote.ifEmpty { USUAL_DNS }

    /** The address of a DNS server, if it can be asked in the usual way. */
    private fun addressOf(server: String) = server.removePrefix("tcp://").removePrefix("udp://").takeIf(Checks::isIp)

    /** What [server] is called, if somebody has to look that up before it can be asked. */
    private fun nameOf(server: String): List<String> {
        val place = server.substringAfter("://").substringBefore('/')
        val host = if (place.startsWith("[")) place.substring(1).substringBefore(']') else place.substringBefore(':')
        return if (addressOf(server) != null || server == ANDROID || Checks.isIp(host)) emptyList() else listOf("full:$host")
    }

    private fun dnsForChecks(resolvers: List<String>): List<JsonObject> {
        if (settings.dns.direct.isEmpty()) return twice(resolvers)
        val names = nameOf(dnsOfNetwork)
        val others = twice(resolvers.filter { names.isNotEmpty() }).map { JsonObject(it + json("domains" to names, "skipFallback" to true)) }
        return others + asksNetwork(dnsOfNetwork)
    }

    /** The DNS server that is asked without the proxy. */
    private val dnsOfNetwork get() = settings.dns.direct.ifEmpty { ANDROID }

    private fun asksNetwork(server: String) = json(
        // Android asks again after five seconds.
        "tag" to DNS_DIRECT, "address" to server, "timeoutMs" to 8000.takeIf { server == ANDROID }, "queryStrategy" to "UseSystem",
    )

    /** The core sends each question only once, and answers may get lost. Who waits for them does so for ten seconds. */
    private fun twice(servers: List<String>) =
        if (servers == listOf(ANDROID)) servers.map(::asksNetwork)
        else (servers + servers).map { JsonObject(asksNetwork(it) + json("timeoutMs" to 1500)) }

    private val vpn get() = settings.mode == Mode.Vpn

    /**
     * Names that are asked at the DNS server of the network: those of servers, as the way to them must
     * not depend on them, those with which phones look for login pages, and those that go direct.
     */
    private fun namesForNetwork(servers: List<Server>): List<String> {
        val addresses = servers.flatMap { listOfNotNull(it.outbound.text("settings.address"), it.outbound.text("$DOWNLOAD.address")) }
        val full = (addresses.filterNot(Checks::isIp) + LOGIN_CHECKS).distinct().sorted().map { "full:$it" }
        return full + settings.rules.filter { it.enabled && it.to == Route.Direct }.flatMap(::domains)
    }

    /** The first one of the [servers] is the one to use. */
    private fun routing(servers: List<Server>): JsonObject {
        val rules = buildList {
            add(rule(METRICS, "inboundTag" to listOf(METRICS_DOOR)))
            // Where the daemon knocks to see whether connections arrive here.
            add(rule(BLOCK, "ip" to listOf("192.0.2.1", "2001:db8::1"), "port" to 9))
            add(rule(DIRECT, "inboundTag" to listOf(DNS_DIRECT)))
            add(rule(PROXY, "inboundTag" to listOf(DNS_REMOTE)))
            add(rule(DNS, "port" to 53))
            // Android first tries TLS with the DNS server of the network. When that is refused it asks as
            // usual. A connection with a name is one the user has set up.
            add(rule(PROXY, "port" to 853, "domain" to listOf("regexp:.")))
            add(rule(BLOCK, "port" to 853))
            // In the other modes the firewall refuses it, so that this does not depend on the server.
            if (settings.mode in listOf(Mode.Bpf2socks, Mode.Vpn) && !servers.all(::allowsQuic)) add(rule(BLOCK_UDP, "network" to "udp", "port" to 443))
            // Some networks only let the server through. Then this goes that way, too.
            if (settings.pushDirect) add(rule(DIRECT, "network" to "tcp", "port" to PUSH_PORTS, "otherwise" to PROXY))
            for (rule in settings.rules) if (rule.enabled) addAll(custom(rule))
            add(rule(PROXY, "network" to "tcp,udp"))
        }
        return json(
            // Rules with addresses need them for connections known by name. The answer is in the DNS cache. With
            // IPIfNonMatch the core would only look for them if no rule matched, but the last one always does.
            "domainStrategy" to if (settings.rules.any { it.enabled && it.ips.isNotEmpty() }) "IPOnDemand" else "AsIs",
            "balancers" to listOf(json("tag" to PROXY, "selector" to listOf(SERVER), "strategy" to FAILOVER.takeIf { servers.size > 1 })),
            "rules" to rules,
        )
    }

    private fun custom(rule: Rule): List<JsonObject> {
        fun to(target: String, network: String = rule.network) = rule(
            target,
            "domain" to domains(rule).takeIf { it.isNotEmpty() },
            "ip" to rule.ips.takeIf { it.isNotEmpty() },
            "port" to rule.ports.takeIf { it.isNotEmpty() },
            "network" to network.takeIf { it.isNotEmpty() },
        )
        return when (rule.to) {
            Route.Proxy -> listOf(to(PROXY))
            Route.Direct -> listOf(to(DIRECT))
            Route.Block -> listOf(to(BLOCK, "tcp"), to(BLOCK_UDP, "udp")).filter { rule.network in listOf("", it.text("network")) }
        }
    }

    /** A name alone would mean all that contain it. */
    private fun domains(rule: Rule) = rule.domains.map { if (':' in it) it else "domain:${it.removePrefix("*.")}" }

    /** Servers are behind a balancer, which can be told to use another one. */
    private fun rule(target: String, vararg conditions: Pair<String, Any?>) =
        json((if (target == PROXY) "balancerTag" else "outboundTag") to target, *conditions)

    companion object {
        /** Where Google sends notifications from. */
        private const val PUSH_PORTS = "5228-5230"

        /** Size of the packets in a VPN. */
        const val MTU = 1500

        /** Level in the core's policy for questions about names. */
        private const val QUESTIONS = 1

        /** Tags of the outbound of the server, and of those it goes through, start with these. */
        private const val SERVER = "px-"
        private const val HOP = "hop-"

        private const val PROXY = "proxy"
        private const val DIRECT = "direct"
        private const val BLOCK = "block"
        private const val BLOCK_UDP = "block-udp"
        private const val DNS = "dns"
        private const val DNS_REMOTE = "dns-remote"
        private const val DNS_DIRECT = "dns-direct"
        private const val DNS_LOOP = "dns-loop"
        private const val METRICS = "metrics"
        private const val METRICS_DOOR = "metrics-in"

        /** If a server does not answer any more the core goes on with the next one that does. */
        private val FAILOVER = json("type" to "failover")

        /** Where the core has no DNS server, but asks the system. The daemon knows better whom to ask. */
        private const val ANDROID = "localhost"

        /** Some servers do not pass on UDP, so the second one is asked over TCP. */
        val USUAL_DNS = listOf("1.1.1.1", "tcp://8.8.8.8")

        /** The core looks for addresses itself, and leaves everything else to the DNS server. */
        private val ANSWERS = listOf(json("action" to "hijack", "qType" to "1,28"), json("action" to "direct"))

        /**
         * Without HTTPS and SVCB records apps do not try QUIC or ECH first. The daemon asks for one to see
         * whether it reaches the core, so the answer must not depend on the name.
         */
        private val NO_HINTS = json("action" to "return", "qType" to "64-65")

        /**
         * Names that only mean something in the network the phone is in. The last ones are those of routers.
         */
        private val LOCAL_NAMES = listOf("regexp:^[^.]+$") + listOf(
            "local", "localdomain", "localhost", "lan", "home.arpa", "internal", "example", "invalid", "test",
            "in-addr.arpa", "ip6.arpa",
            "asusrouter.com", "fritz.box", "hiwifi.com", "homerouter.cpe", "leike.cc", "miwifi.com", "my.router", "mywifiext.net",
            "oasisauth.h3c.com", "orbilogin.com", "peiluyou.com", "phicomm.me", "router.asus.com", "router.ctc",
            "routerlogin.com", "routerlogin.net", "setmeup.arubanetworks.com", "tendawifi.com", "tplinkap.net",
            "tplinkmodem.net", "tplinkrepeater.net", "tplinkwifi.net", "tplogin.cn", "zte.home",
        ).map { "domain:$it" }

        /** Names that phones ask for to find out whether a network wants them to log in. */
        private val LOGIN_CHECKS = listOf(
            "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "connectivitycheck.grapheneos.network",
            "connect.rom.miui.com", "connectivitycheck.platform.hicloud.com", "conn1.coloros.com", "conn2.coloros.com",
            "conn1.oppomobile.com", "conn2.oppomobile.com", "wifi.vivo.com.cn",
        )

        /** Tag of the outbound that leads to [server]. */
        internal fun tagOf(server: Server) = SERVER + server.id

        /** A Unix socket in the directory the core runs in, for its user alone. */
        private fun socket(name: String) = "/proc/self/cwd/$name,0600"
    }
}

/** Where XHTTP describes a second connection for downloads. */
internal const val DOWNLOAD = "streamSettings.xhttpSettings.downloadSettings"

/** Whether the connection that [outbound] describes at [path] runs over UDP. */
internal fun usesUdp(outbound: JsonObject, path: String): Boolean = when (outbound.text("$path.network")) {
    "kcp", "hysteria" -> true
    "xhttp" -> outbound.text("$path.security") == "tls" && outbound.at("$path.tlsSettings.alpn")?.let(::strings) == listOf("h3")
    else -> false
}

/** Whether the core drops QUIC by itself, as it does with shared connections if it is not told otherwise. */
private fun dropsQuic(outbound: JsonObject): Boolean {
    val multiplex = outbound.obj("settings.multiplex") ?: return false
    return sharesConnections(multiplex) && multiplex.text("xudpProxyUDP443") in listOf(null, "reject")
}

/** [outbound] with what the core insists on, and without settings that are not in use. */
internal fun complete(outbound: JsonObject): JsonObject {
    var out = inUse(outbound)
    if (out.text("protocol") == "vless" && out.text("settings.encryption") == null) out = out.setting("settings.encryption", "none")
    if (out.obj(DOWNLOAD) != null && out.text("$DOWNLOAD.address") == null) {
        out.at("settings.address")?.let { out = out.setting("$DOWNLOAD.address", it) }
    }
    if (out.text("streamSettings.network") == "hysteria") out = out.setting("streamSettings.hysteriaSettings.version", JsonPrimitive(2))
    return out
}
