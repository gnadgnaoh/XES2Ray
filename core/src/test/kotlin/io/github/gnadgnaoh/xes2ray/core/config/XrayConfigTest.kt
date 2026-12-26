package io.github.gnadgnaoh.xes2ray.core.config

import io.github.gnadgnaoh.xes2ray.core.complaint
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.REALITY_KEY
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.link.jsonOf
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.realCores
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigTest {
    private val links = mapOf(
        "ws" to "type=ws&security=tls&path=%2Fa&host=a.example.com",
        "xhttp" to "type=xhttp&security=tls&path=%2Fa&host=a.example.com&alpn=h3%2Ch2",
        "h3" to "type=xhttp&security=tls&path=%2Fa&alpn=h3&mode=stream-one",
        "vision" to "type=tcp&security=reality&sni=a.example.com&pbk=$REALITY_KEY&sid=ab&flow=xtls-rprx-vision",
        "grpc" to "type=grpc&security=tls&serviceName=s",
        "httpupgrade" to "type=httpupgrade&security=tls&path=%2Fa",
        "kcp" to "type=kcp&security=tls&headerType=dtls&seed=s",
        "hysteria" to "type=hysteria&security=tls&auth=x&alpn=h3",
    ).mapValues { (id, query) -> server(id, "vless://$ID@a.example.com:443?$query") }

    private fun server(id: String, link: String, via: String? = null) = Server(id, id, VlessLink.read(link).outbound, via = via)

    private fun config(settings: Settings = Settings(), servers: Collection<Server> = emptyList(), ipv6: Boolean = true) =
        XrayConfig(settings, servers.toList(), ipv6)

    private fun JsonObject.list(path: String): List<JsonObject> {
        val parts = path.split('.')
        val holder = parts.dropLast(1).fold(this) { at, key -> at.getValue(key).jsonObject }
        return (holder.getValue(parts.last()) as JsonArray).map { it.jsonObject }
    }

    @Test
    fun `the cores accept every transport`() {
        for ((name, server) in links) assertNull(name, complaint(config().of(server)))
    }

    @Test
    fun `the cores accept every mode`() {
        for (mode in Mode.entries) assertNull(mode.name, complaint(config(Settings(mode)).of(links.getValue("ws"))))
    }

    @Test
    fun `the cores accept every setting`() {
        val settings = listOf(
            Settings(ipv6 = Auto.Off, quic = Auto.On, pushDirect = false, logLevel = LogLevel.None),
            Settings(dns = Dns(listOf("https://dns.google/dns-query", "tcp://1.1.1.1"), "https://1.1.1.1/dns-query", mapOf("a.lan" to "192.168.1.2"))),
            Settings(dns = Dns(listOf("9.9.9.9", "h2c://1.1.1.1/dns-query"), "192.168.1.1")),
            Settings(
                rules = listOf(
                    Rule(Route.Direct, domains = listOf("domain:vn"), ips = listOf("203.0.113.0/24", "2001:db8::/32")),
                    Rule(Route.Block, domains = listOf("keyword:ads", "full:t.example.com", "regexp:^ads?[0-9]*\\.")),
                    Rule(Route.Proxy, ports = "80,8000-9000", network = "tcp"),
                    Rule(Route.Block, enabled = false, domains = listOf("nonsense::")),
                ),
            ),
        )
        for (one in settings) assertNull(complaint(config(one, ipv6 = one.ipv6 != Auto.Off).of(links.getValue("ws"))))
    }

    @Test
    fun `a server can go through others`() {
        val far = links.getValue("xhttp").copy(via = "vision")
        val near = links.getValue("vision").copy(via = "xhttp") // a loop, which has to end
        val config = config(servers = listOf(far, near)).of(far)
        val outbounds = config.list("outbounds")
        assertEquals(listOf("px-xhttp", "hop-vision", "direct", "block", "block-udp", "dns"), outbounds.map { it.text("tag") })
        assertEquals("hop-vision", outbounds[0].text("streamSettings.sockopt.dialerProxy"))
        assertNull(outbounds[1].text("streamSettings.sockopt.dialerProxy"))
        assertNull(complaint(config))
    }

    @Test
    fun `the dialer of a chain is used by the download route too`() {
        val split = links.getValue("xhttp").let {
            val extra = """{"xhttpSettings":{"downloadSettings":{"address":"d.example.com","port":443,"network":"xhttp","security":"tls"}}}"""
            it.copy(outbound = JsonObject(it.outbound + ("streamSettings" to JsonObject(it.outbound.getValue("streamSettings").jsonObject + jsonOf(extra)))), via = "ws")
        }
        val config = config(servers = links.values).of(split)
        assertEquals("hop-ws", config.list("outbounds")[0].text("streamSettings.xhttpSettings.downloadSettings.sockopt.dialerProxy"))
        assertTrue("full:d.example.com" in config.list("dns.servers")[0].getValue("domains").jsonArray.toString())
        assertNull(complaint(config))
    }

    @Test
    fun `quic is refused only when the server is reached over tcp`() {
        val quicFriendly = links.filterValues(config()::allowsQuic).keys
        assertEquals(setOf("h3", "kcp", "hysteria"), quicFriendly)
        assertFalse(config(Settings(quic = Auto.Off)).allowsQuic(links.getValue("h3")))
        assertTrue(config(Settings(quic = Auto.On)).allowsQuic(links.getValue("ws")))
        assertFalse(config(servers = links.values).allowsQuic(links.getValue("h3").copy(via = "ws")))

        fun sharing(multiplex: String) = links.getValue("kcp").let { it.copy(outbound = it.outbound.setting("settings.multiplex", jsonOf(multiplex))) }
        assertFalse(config().allowsQuic(sharing("""{"maxInnerConns":8}""")))
        assertTrue(config().allowsQuic(sharing("""{"maxInnerConns":8,"xudpProxyUDP443":"allow"}""")))
    }

    @Test
    fun `somebody knows where a dns server with a name is`() {
        val server = links.getValue("ws")
        fun whoKnows(servers: List<JsonObject>, name: String) =
            servers.filter { "\"full:$name\"" in it["domains"].toString() }.map { it.text("address") }
        for (place in listOf("https://dns.google/dns-query", "tcp://dns.google:53", "h2c://dns.google:80/a")) {
            val config = config(Settings(dns = Dns(direct = place)))
            val whole = config.of(server)
            assertEquals(place, listOf("localhost"), whoKnows(whole.list("dns.servers"), "dns.google"))
            assertNull(place, complaint(whole))
            val checks = config.forChecks(listOf(server), "@door", listOf("192.0.2.53"))
            assertEquals(listOf("192.0.2.53", "192.0.2.53"), whoKnows(checks.list("dns.servers"), "dns.google"))
            assertEquals(place, checks.list("dns.servers").last().text("address"))
        }
        for (place in listOf("https://[2001:db8::1]:444/a", "tcp://1.1.1.1:53", "9.9.9.9", "")) {
            val config = config(Settings(dns = Dns(direct = place)))
            assertTrue(config.of(server).list("dns.servers")[1].getValue("domains").jsonArray.none { "full:" in it.toString() })
            assertTrue(config.forChecks(listOf(server), "@door", listOf("192.0.2.53")).list("dns.servers").none { "domains" in it })
        }
    }

    @Test
    fun `blocked udp stays blocked`() {
        val rules = listOf(Rule(Route.Block, domains = listOf("domain:example.com")), Rule(Route.Block, ports = "81", network = "udp"))
        val routes = config(Settings(rules = rules, pushDirect = false)).of(links.getValue("ws")).list("routing.rules").takeLast(4)
        assertEquals(listOf("block" to "tcp", "block-udp" to "udp", "block-udp" to "udp", null to "tcp,udp"), routes.map { it.text("outboundTag") to it.text("network") })
    }

    @Test
    fun `with other servers only their outbounds differ`() {
        val config = config(servers = links.values)
        val rests = links.values.map { server ->
            val whole = config.of(server)
            JsonObject(whole + ("outbounds" to JsonArray(whole.list("outbounds").drop(1))))
        }
        assertEquals(1, rests.distinct().size)
        assertEquals("full:a.example.com", rests[0].list("dns.servers")[0].getValue("domains").jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun `other questions of a vpn go to a server that can be asked in the usual way`() {
        fun asked(vararg servers: String): String? {
            val config = config(Settings(Mode.Vpn, dns = Dns(servers.toList()))).of(links.getValue("ws"))
            assertNull(complaint(config))
            return config.list("outbounds").first { it.text("tag") == "dns" }.text("settings.rewriteAddress")
        }
        assertEquals("1.1.1.1", asked())
        assertEquals("9.9.9.9", asked("https://dns.google/dns-query", "tcp://9.9.9.9"))
        assertEquals("1.1.1.1", asked("https://dns.google/dns-query"))
    }

    @Test
    fun `apps that get no ipv6 are told of no such addresses`() {
        val servers = config(ipv6 = false).of(links.getValue("ws")).list("dns.servers")
        assertEquals(listOf("UseSystem", "UseSystem", "UseIPv4", "UseIPv4"), servers.map { it.text("queryStrategy") })
    }

    @Test
    fun `the cores tell what they have against a server`() {
        val good = links.getValue("ws")
        for (core in Core.entries) {
            val library = Library(settings = Settings(core = core))
            for ((name, server) in links) assertNull(name, realCores.complaint(library, server))
            assertNull(realCores.complaint(library.copy(servers = listOf(good)), links.getValue("vision").copy(via = "ws")))
            val bad = good.copy(outbound = good.outbound.setting("settings.encryption", "nonsense"))
            assertTrue(realCores.complaint(library, bad)!!.contains("encryption"))
        }
        val dead = good.copy(outbound = good.outbound.setting("settings.id", "far too long to be the name of a user of any server"))
        assertTrue(realCores.complaint(Library(), dead)!!.startsWith("Failed to start: px-ws: "))
    }

    @Test
    fun `servers are found by whoever knows their names`() {
        fun asked(settings: Settings, resolvers: List<String>): List<String?> {
            val config = XrayConfig(settings, emptyList(), ipv6 = true).forChecks(listOf(links.getValue("ws")), "/door", resolvers)
            assertNull(complaint(config))
            return config.list("dns.servers").map { it.text("address") }
        }
        val network = listOf("192.168.1.1", "fd00::1")
        assertEquals(listOf("localhost"), asked(Settings(), emptyList()))
        assertEquals(network + network, asked(Settings(), network))
        assertEquals(6, asked(Settings(), network + network).size)
        assertEquals(listOf("9.9.9.9"), asked(Settings(dns = Dns(direct = "9.9.9.9")), network))
    }

    @Test
    fun `connections suit a phone unless the user wants something else`() {
        fun stream(server: Server) = config().of(server).list("outbounds")[0].getValue("streamSettings").jsonObject
        val tcp = jsonOf(
            """{"tcpKeepAliveIdle":240,"tcpKeepAliveInterval":60,"tcpUserTimeout":30000,"domainStrategy":"ForceIP","happyEyeballs":{"tryDelayMs":250}}""",
        )
        assertEquals(tcp, stream(links.getValue("ws"))["sockopt"])
        assertEquals(jsonOf("""{"domainStrategy":"ForceIPv4v6"}"""), stream(links.getValue("h3"))["sockopt"])
        assertEquals("30", stream(links.getValue("h3")).text("finalmask.quicParams.keepAlivePeriod"))
        assertEquals("262144", stream(links.getValue("xhttp")).text("xhttpSettings.scMaxEachPostBytes"))
        assertNull(stream(links.getValue("h3")).text("xhttpSettings.scMaxEachPostBytes"))

        val own = jsonOf("""{"tcpKeepAliveIdle":-1,"tcpUserTimeout":5000,"domainStrategy":"AsIs"}""")
        val chosen = links.getValue("ws").let { it.copy(outbound = it.outbound.setting("streamSettings.sockopt", own)) }
        assertEquals(JsonObject(own + tcp.filterKeys { it == "happyEyeballs" }), stream(chosen)["sockopt"])

        val address = links.getValue("ws").let { it.copy(outbound = it.outbound.setting("settings.address", "2001:db8::1")) }
        assertNull(stream(address).text("sockopt.domainStrategy"))
    }

    @Test
    fun `settings of transports that are not in use are left out`() {
        val stream = links.getValue("ws").outbound.getValue("streamSettings").jsonObject
        val leftovers = jsonOf("""{"xhttpSettings":{"mode":"nonsense"},"realitySettings":{"publicKey":"x"}}""")
        val server = links.getValue("ws").copy(outbound = JsonObject(links.getValue("ws").outbound + ("streamSettings" to JsonObject(stream + leftovers))))
        assertNull(complaint(config().of(server)))
    }
}
