package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.clearing
import io.github.gnadgnaoh.xes2ray.core.complaints
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.REALITY_KEY
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.jsonList
import io.github.gnadgnaoh.xes2ray.core.link.jsonOf
import io.github.gnadgnaoh.xes2ray.core.merge
import io.github.gnadgnaoh.xes2ray.core.realCore
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private val key32 = REALITY_KEY
private val key1184 = "A".repeat(1579) // 1184 zero bytes
private val key1952 = "A".repeat(2603)

private fun vless(changes: String) = jsonOf(
    """{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"$ID"},"streamSettings":{"security":"tls"}}""",
).merge(jsonOf(changes))

class ProblemsTest {
    /** Every field that can be shown gets a value of its kind, and the app has to judge the result like the cores do. */
    @Test
    fun `the app and the cores agree on every field`() {
        val racing = """{"domainStrategy":"UseIP","happyEyeballs":{"tryDelayMs":250}}"""
        val setups = listOf(
            "raw" to """{"settings":{"flow":"xtls-rprx-vision","multiplex":{"xudpMaxInnerConns":8}}}""",
            "raw detailed" to """{"streamSettings":{"tlsSettings":{"certificates":[]},"sockopt":$racing}}""",
            "raw http" to """{"streamSettings":{"rawSettings":{"header":{"type":"http"}}}}""",
            "ws" to """{"settings":{"multiplex":{"maxInnerConns":8}},"streamSettings":{"network":"ws"}}""",
            "httpupgrade" to """{"streamSettings":{"network":"httpupgrade"}}""",
            "grpc" to """{"streamSettings":{"network":"grpc","security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32"}}}""",
            "kcp" to """{"streamSettings":{"network":"kcp"}}""",
            "hysteria" to """{"streamSettings":{"network":"hysteria"}}""",
            "xhttp" to """{"streamSettings":{"network":"xhttp","xhttpSettings":{"mode":"packet-up","xPaddingObfsMode":true,"sessionIDTable":"hex","sessionIDLength":16,
                "sessionIDPlacement":"query","seqPlacement":"query","uplinkDataPlacement":"header",
                "downloadSettings":{"network":"xhttp","security":"tls","port":443,"tlsSettings":{"certificates":[]}}}}}""",
            "xhttp split" to """{"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"network":"xhttp","security":"reality","port":443,
                "realitySettings":{"serverName":"a.example.com","publicKey":"$key32"},"sockopt":$racing,
                "xhttpSettings":{"xPaddingObfsMode":true,"sessionIDPlacement":"query"}}}}}""",
        )
        val paths = mutableMapOf<String, String>()
        val changed = linkedMapOf<String, JsonObject>()
        for ((name, changes) in setups) {
            val start = vless(changes)
            assertEquals(name, emptyList<Problem>(), problemsOf(start))
            for (section in sectionsOf(start).filter { it.shown(start) }) {
                for (field in section.fields.filter { it.shown(section.here(start)) && it.path != "network" }) {
                    for (value in samples(field)) {
                        val case = "$name: ${section.scope}.${field.path} = $value"
                        paths[case] = "${section.scope}.${field.path}"
                        changed[case] = with(section) { set(prepared(start, field), field, value) }
                    }
                }
            }
        }
        val all = sectionsOf(vless("{}")).flatMap { section -> section.fields.map { "${section.scope}.${it.path}" } }.toSet()
        val complaints = realCore.complaints(changed)
        val problems = changed.mapValues { errors(it.value) }.filterValues { it.isNotEmpty() }
        assertEquals("only the core objects", "", (complaints - problems.keys).entries.joinToString("\n"))
        assertEquals("only the app objects", "", (problems - complaints.keys).entries.joinToString("\n"))
        assertEquals(setOf("streamSettings.network"), all - (paths - problems.keys).values.toSet())
    }

    private fun errors(outbound: JsonObject) = problemsOf(outbound).filterNot { it.isWarning }

    /** Fields that are only allowed together with another one. */
    private fun Section.prepared(outbound: JsonObject, field: Field): JsonObject = when (field.path) {
        "xmux.maxConcurrency" -> outbound.clearing("$scope.xhttpSettings.xmux.maxConnections")
        "happyEyeballs.tryDelayMs" -> outbound.setting("$scope.domainStrategy", "UseIP")
        "quicParams.congestion" -> outbound.setting("$scope.quicParams.brutalUp", "20 mbps")
        else -> outbound
    }

    /** Values that go through the same parser as what people type. */
    private fun samples(field: Field): List<JsonElement> {
        val texts = when (val kind = field.kind) {
            is Kind.Switch -> listOf("true", "false")
            is Kind.Whole -> listOf("${kind.range.first}", "${minOf(kind.range.last, 2_000_000)}")
            is Kind.Span -> listOf("${kind.range.first}", "${maxOf(kind.range.first, 32)}-${minOf(kind.range.last, 2_000_000)}")
            is Kind.Choice -> return kind.options.mapNotNull { it.value }
            is Kind.Numbers -> listOf(List(kind.count) { 900 }.joinToString())
            is Kind.Headers -> listOf("X-Test: a b\nAccept: */*")
            is Kind.Authorities -> listOf(CERTIFICATE)
            is Kind.Raw -> listOf(kind.example)
            is Kind.Part -> return listOf(kind.initial)
            is Kind.Layers -> return kind.types.map { layer -> jsonList(json("type" to layer.type, "settings" to filled(layer.fields))) }
            is Kind.Records -> return listOf(JsonArray(listOf(filled(kind.fields))))
            is Kind.Lines -> listOf(
                when (field.path) {
                    "tlsSettings.curvePreferences" -> "X25519\nCurveP256"
                    "lengths", "delays" -> "3-5\n10"
                    else -> "10.0.0.1"
                },
            )
            is Kind.Line -> listOf(lines[field.path.substringAfterLast('.')] ?: "a.example.com")
        }
        return texts.map { text ->
            when (val parsed = field.kind.read(text)) {
                is Parsed.Ok -> parsed.value
                is Parsed.Bad -> throw AssertionError("${field.path}: ${parsed.why.en}")
            }
        }
    }

    /** In the order of the form, because a field may depend on those above it. */
    private fun filled(fields: List<Field>): JsonObject = fields.fold(EmptyObject) { scope, field ->
        val value = if (field.shown(Here(EmptyObject, scope))) samples(field).firstOrNull() else null
        if (value == null) scope else scope.setting(field.path, value)
    }

    private val lines = mapOf(
        "id" to ID, "encryption" to "mlkem768x25519plus.native.0rtt.$key1184", "sendThrough" to "10.0.0.1", "pinnedPeerCertSha256" to "AB:".repeat(32).trimEnd(':'),
        "echConfigList" to "https://1.1.1.1/dns-query", "cipherSuites" to "TLS_AES_128_GCM_SHA256", "publicKey" to key32, "shortId" to "0123abcd",
        "spiderX" to "/x", "mldsa65Verify" to key1952, "brutalUp" to "20 mbps", "brutalDown" to "1g", "remotePorts" to "443,20000-30000",
        "level" to "6", "opt" to "13", "value" to "1", "customTable" to "", "method" to "GET", "version" to "1.1", "status" to "200", "path" to "/a?ed=2048", "sessionIDTable" to "hex",
    )

    /** What the app refuses, the core refuses as well, so the messages are never wrong. */
    @Test
    fun `the core refuses what the app calls a problem`() {
        val refused = listOf(
            """{"streamSettings":{"network":"ws","security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"uplinkDataPlacement":"cookie"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"uplinkHTTPMethod":"GET","mode":"stream-up"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDTable":"hex"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"xmux":{"maxConnections":2,"maxConcurrency":3}}}}""",
            """{"settings":{"id":"${"x".repeat(31)}"}}""",
            """{"settings":{"encryption":"mlkem768x25519plus.native.0rtt.abc"}}""",
            """{"settings":{"flow":"xtls-rprx-direct"}}""",
            """{"streamSettings":{"security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"abc"}}}""",
            """{"streamSettings":{"security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32","shortId":"abc"}}}""",
            """{"streamSettings":{"tlsSettings":{"pinnedPeerCertSha256":"abcd"}}}""",
            """{"streamSettings":{"finalmask":{"quicParams":{"brutalUp":"1 kbps"}}}}""",
            """{"streamSettings":{"finalmask":{"quicParams":{"congestion":"force-brutal"}}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","interval":3}}]}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"fakequic"}]}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"fakequic","settings":{"sni":"192.0.2.1"}}]}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"fakequic","settings":{"sni":"a.example.com"}},{"type":"noise"}]}}}""",
            """{"streamSettings":{"finalmask":{"tcp":[{"type":"nonsense"}]}}}""",
            """{"streamSettings":{"security":"none","finalmask":{"tcp":[{"type":"fakehello","settings":{"sni":"a.example.com"}}]}}}""",
            """{"streamSettings":{"security":"tls","finalmask":{"tcp":[{"type":"fakehello","settings":{"sni":"192.0.2.1"}}]}}}""",
            """{"streamSettings":{"security":"tls","finalmask":{"tcp":[{"type":"fragment","settings":{"length":3}},{"type":"fakehello","settings":{"sni":"a.example.com"}}]}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"fakequic","settings":{"sni":"a.example.com"}}]}}}""",
            """{"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3","h2"]},"finalmask":{"udp":[{"type":"fakequic","settings":{"sni":"a.example.com"}}]}}}""",
            """{"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3"]},"finalmask":{"tcp":[{"type":"fakehello","settings":{"sni":"a.example.com"}}]}}}""",
            """{"streamSettings":{"network":"hysteria","finalmask":{"tcp":[{"type":"fakehello","settings":{"sni":"a.example.com"}}]}}}""",
            """{"sendThrough":"example.com"}""",
            """{"streamSettings":{"network":"kcp","kcpSettings":{"mtu":1400,"maxSendingWindow":1399}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDTable":"number","sessionIDLength":9}}}""",
        )
        for (changes in refused) assertTrue(changes, errors(vless(changes)).isNotEmpty())
        assertEquals(refused, realCore.complaints(refused.associateWith(::vless)).keys.toList())
    }

    /** Every way that the form offers, with and without the other settings, over everything that can carry it. */
    @Test
    fun `the core takes every fake SNI that the app offers`() {
        val reality = """"security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32"}"""
        val overTcp = listOf(
            """{"settings":{"flow":"xtls-rprx-vision"}}""",
            """{"settings":{"flow":"xtls-rprx-vision"},"streamSettings":{$reality}}""",
            """{"streamSettings":{"network":"ws"}}""",
            """{"streamSettings":{"network":"httpupgrade"}}""",
            """{"streamSettings":{"network":"grpc"}}""",
            """{"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h2"]}}}""",
            """{"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3","h2"]}}}""",
            """{"streamSettings":{"network":"xhttp",$reality}}""",
        )
        val overUdp = listOf(
            """{"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3"]}}}""",
            """{"streamSettings":{"network":"hysteria"}}""",
            """{"streamSettings":{"network":"kcp"}}""",
        )
        val tcp = fakes("tcp", "fakehello", listOf(EmptyObject))
        val udp = fakes("udp", "fakequic", listOf(EmptyObject, json("count" to 16, "delay" to "0-1000")))
        assertEquals(setOf(null, "sequence", "ttl", "timestamp", "md5", "ack", "checksum", "datanoack"), tcp.map { it.text("way") }.toSet())
        assertEquals(setOf(null, "full", "ttl", "checksum"), udp.map { it.text("way") }.toSet())

        val hop = jsonOf("""{"type":"udphop","settings":{"mode":"intervalLocal"}}""")
        val noise = json("type" to "noise", "settings" to EmptyObject)
        fun hello(settings: JsonObject) = json("type" to "fakehello", "settings" to settings)
        fun quic(settings: JsonObject) = json("type" to "fakequic", "settings" to settings)
        val masks = tcp.map { overTcp to json("tcp" to listOf(hello(it))) } +
            udp.map { overUdp to json("udp" to listOf(quic(it))) } +
            // A server may have both, and other masks stay possible around the one for QUIC.
            (overTcp + overUdp to json("tcp" to listOf(hello(tcp.first())), "udp" to listOf(quic(udp.first())))) +
            (overUdp to json("udp" to listOf(noise, quic(udp.first()), hop)))
        val servers = masks.flatMap { (carriers, mask) -> carriers.map { "$it $mask" to vless(it).setting("streamSettings.finalmask", mask) } }.toMap()
        for ((name, server) in servers) assertEquals(name, emptyList<Problem>(), problemsOf(server))
        assertEquals(emptyMap<String, String>(), realCore.complaints(servers))
    }

    /** The settings of a fake SNI for each way in the form, also with a TTL where there is a field for it. */
    private fun fakes(part: String, type: String, others: List<JsonObject>): List<JsonObject> {
        val layers = sectionsOf(vless("{}")).single { it.id == "mask" }.fields.single { it.path == part }.kind as Kind.Layers
        val fields = layers.types.single { it.type == type }.fields
        val hops = fields.single { it.path == "ttl" }
        return (fields.single { it.path == "way" }.kind as Kind.Choice).options.flatMap { option ->
            val plain = json("sni" to "b.example.com", "way" to option.value)
            val ends = if (hops.shown(Here(EmptyObject, plain))) listOf(1, 255).map { plain.setting("ttl", JsonPrimitive(it)) } else emptyList()
            (listOf(plain) + ends).flatMap { one -> others.map { JsonObject(one + it) } }
        }
    }

    /** Xray has these, but nobody uses them. */
    @Test
    fun `what the core does not have is refused by it and by the app`() {
        val encrypted = """"settings":{"encryption":"mlkem768x25519plus.native.0rtt.$key32"}"""
        val rare = listOf(
            """{$encrypted,"streamSettings":{"network":"xdrive","xdriveSettings":{"service":"local","remoteFolder":"x"}}}""",
            """{"streamSettings":{"finalmask":{"tcp":[{"type":"xmc","settings":{"password":"x"}}]}}}""",
        ) + listOf("xdns", "xicmp", "turn", "realm").map { """{"streamSettings":{"network":"kcp","finalmask":{"udp":[{"type":"$it","settings":{}}]}}}""" }
        for (changes in rare) assertTrue(changes, errors(vless(changes)).isNotEmpty())
        val complaints = realCore.complaints(rare.associateWith(::vless))
        assertEquals(rare, complaints.keys.toList())
        for (complaint in complaints.values) assertTrue(complaint, "is not supported" in complaint)
    }

    @Test
    fun `plain VLESS is fine on a local network`() {
        fun plain(address: String) = vless("""{"settings":{"address":"$address"},"streamSettings":{"security":null}}""")
        val local = listOf("192.168.1.5", "172.20.0.1", "10.1.1.1", "fd00::1", "router", "nas.home.arpa", "127.0.0.1")
        val public = listOf("172.32.0.1", "8.8.8.8", "2001:4860::1", "example.org")
        for (address in local) assertEquals(address, 0, problemsOf(plain(address)).size)
        // Elsewhere the user decides about it.
        for (address in public) assertEquals(address, listOf(true), problemsOf(plain(address)).map { it.isWarning })
        assertEquals(emptyMap<String, String>(), realCore.complaints((local + public).associateWith(::plain)))
    }
}

private val CERTIFICATE = """
    -----BEGIN CERTIFICATE-----
    MIIBdTCCARugAwIBAgIUCbcDhPJCfvKwZ0ix+dMFMPZj6CswCgYIKoZIzj0EAwIw
    DzENMAsGA1UEAwwEVGVzdDAgFw0yNjEyMjIxNTAzNDhaGA8yMTI2MTEyODE1MDM0
    OFowDzENMAsGA1UEAwwEVGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABO8w
    6LQMhWKj+enPHvOKSj8zsDWESeuGzA0+vvh5cTffeGp6FIqjKvgr756yCzwO8LWu
    epGgMr8HOmgtYU5gRLyjUzBRMB0GA1UdDgQWBBTNcny+AJaV8EDtmZZYwJMDPd7M
    TDAfBgNVHSMEGDAWgBTNcny+AJaV8EDtmZZYwJMDPd7MTDAPBgNVHRMBAf8EBTAD
    AQH/MAoGCCqGSM49BAMCA0gAMEUCIQDDKHSOCs+ahGLT7I5hJv2jVF17l2JCgEWH
    DtiiVY2fLAIgZ6YFnwG/64mgq/EpbbqkbIAf61yWiLlkOpsNijd8xtM=
    -----END CERTIFICATE-----
""".trimIndent()
