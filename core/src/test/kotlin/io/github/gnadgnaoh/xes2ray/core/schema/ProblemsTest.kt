package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.Xray
import io.github.gnadgnaoh.xes2ray.core.clearing
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.REALITY_KEY
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.jsonList
import io.github.gnadgnaoh.xes2ray.core.link.jsonOf
import io.github.gnadgnaoh.xes2ray.core.merge
import io.github.gnadgnaoh.xes2ray.core.setting
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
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
    /** Every field that can be shown gets a value of its kind, and the app has to judge the result like Xray does. */
    @Test
    fun `the app and xray agree on every field`() {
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
            "xdrive" to """{"settings":{"encryption":"mlkem768x25519plus.native.0rtt.$key32","multiplex":{"maxInnerConns":8}},
                "streamSettings":{"network":"xdrive","xdriveSettings":{"service":"s3","remoteFolder":"f","secrets":["a","b"],
                "s3":{"endpoint":"https://s3.example.com","region":"r","bucket":"bucket"}}}}""",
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
        val complaints = Xray.complaints(changed)
        val problems = changed.mapValues { problemsOf(it.value) }.filterValues { it.isNotEmpty() }
        assertEquals("only Xray objects", "", (complaints - problems.keys).entries.joinToString("\n"))
        // Xray loads these and fails later, on the first connection.
        val later = setOf("settings.flow", "settings.multiplex.maxInnerConns", "streamSettings.security")
        val early = (problems - complaints.keys).filterValues { found -> found.none { it.path in later } }
        assertEquals("only the app objects", "", early.entries.joinToString("\n"))

        val all = sectionsOf(vless("{}")).flatMap { section -> section.fields.map { "${section.scope}.${it.path}" } }.toSet()
        val good = (paths - problems.keys).values.toSet()
        assertEquals(setOf("streamSettings.network", "streamSettings.xdriveSettings.template"), all - good)
    }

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
            is Kind.Layers -> return kind.types.flatMap { layer -> filled(layer).map { jsonList(json("type" to layer.type, "settings" to it)) } }
            is Kind.Records -> return listOf(JsonArray(listOf(filled(kind.fields))))
            is Kind.Lines -> listOf(
                when (field.path) {
                    "tlsSettings.curvePreferences" -> "X25519\nCurveP256"
                    "lengths", "delays" -> "3-5\n10"
                    "xdriveSettings.secrets" -> "a\nb"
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

    private fun filled(layer: Layer): List<JsonObject> {
        val all = filled(layer.fields)
        return when (layer.type) {
            "noise" -> listOf(JsonObject(all - "script"))
            "realm" -> listOf(JsonObject(all + jsonOf("""{"url":"realm://token@a.example.com/name","stunServers":["stun.example.com:3478"]}""")))
            // Some of its fields take the place of others.
            "xmc" -> listOf(all, filled(layer.fields.filter { it.path !in setOf("yggdrasil", "noPadding") }))
            else -> listOf(all)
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
        "endpoint" to "https://s3.example.com", "bucket" to "bucket", "level" to "6", "opt" to "13", "value" to "1", "customTable" to "",
        "username" to "Steve", "uuid" to ID, "server" to "turn:turn.example.com:3478?transport=udp", "dataChannel" to "app:data", "paddingChannel" to "app:pad",
        "method" to "GET", "version" to "1.1", "status" to "200", "path" to "/a?ed=2048", "sessionIDTable" to "hex",
    )

    /** What the app refuses, Xray refuses as well, so the messages are never wrong. */
    @Test
    fun `xray refuses what the app calls a problem`() {
        val drive = """{"settings":{"encryption":"mlkem768x25519plus.native.0rtt.$key32"},"""
        val refused = listOf(
            """{"streamSettings":{"security":null}}""",
            """{"streamSettings":{"network":"ws","security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"uplinkDataPlacement":"cookie"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"uplinkHTTPMethod":"GET","mode":"stream-up"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDTable":"hex"}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"xmux":{"maxConnections":2,"maxConcurrency":3}}}}""",
            """{"streamSettings":{"network":"xdrive","xdriveSettings":{"service":"local"}}}""",
            """{"settings":{"encryption":"mlkem768x25519plus.native.0rtt.$key32","multiplex":{"maxInnerConns":8,"xudpProxyUDP443":"skip"}},
                "streamSettings":{"network":"xdrive","xdriveSettings":{"service":"local","remoteFolder":"x"}}}""",
            """{"settings":{"id":"${"x".repeat(31)}"}}""",
            """{"settings":{"encryption":"mlkem768x25519plus.native.0rtt.abc"}}""",
            """{"settings":{"flow":"xtls-rprx-direct"}}""",
            """{"streamSettings":{"security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"abc"}}}""",
            """{"streamSettings":{"security":"reality","realitySettings":{"serverName":"a.example.com","publicKey":"$key32","shortId":"abc"}}}""",
            """{"streamSettings":{"tlsSettings":{"pinnedPeerCertSha256":"abcd"}}}""",
            """{"streamSettings":{"finalmask":{"quicParams":{"brutalUp":"1 kbps"}}}}""",
            """{"streamSettings":{"finalmask":{"quicParams":{"congestion":"force-brutal"}}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","interval":3}}]}}}""",
            """{"streamSettings":{"finalmask":{"tcp":[{"type":"nonsense"}]}}}""",
            """{"streamSettings":{"finalmask":{"udp":[{"type":"turn","settings":{"servers":[{"server":"turns:a.example.com","username":"a","password":"b"}]}}]}}}""",
            """{"sendThrough":"example.com"}""",
            """{"streamSettings":{"network":"kcp","kcpSettings":{"mtu":1400,"maxSendingWindow":1399}}}""",
            """{"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDTable":"number","sessionIDLength":9}}}""",
            """$drive"streamSettings":{"network":"xdrive","xdriveSettings":{"service":"google-drive","remoteFolder":"x","secrets":["a","b"]}}}""",
            """$drive"streamSettings":{"network":"xdrive","tlsSettings":{"alpn":["h3"]},"xdriveSettings":{"service":"local","remoteFolder":"x"},
                "finalmask":{"quicParams":{"congestion":"brutal"}}}}""",
            """$drive"streamSettings":{"network":"xdrive","tlsSettings":{"alpn":["h3"]},"xdriveSettings":{"service":"google-drive","remoteFolder":"x",
                "secrets":["a","b","c"]},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"x"}}]}}}""",
        )
        for (changes in refused) assertTrue(changes, problemsOf(vless(changes)).isNotEmpty())
        assertEquals(refused, Xray.complaints(refused.associateWith(::vless)).keys.toList())
    }

    @Test
    fun `plain VLESS is fine on a local network`() {
        fun plain(address: String) = vless("""{"settings":{"address":"$address"},"streamSettings":{"security":null}}""")
        val local = listOf("192.168.1.5", "172.20.0.1", "10.1.1.1", "fd00::1", "router", "nas.home.arpa", "127.0.0.1")
        val public = listOf("172.32.0.1", "8.8.8.8", "2001:4860::1", "example.org")
        for (address in local) assertEquals(address, 0, problemsOf(plain(address)).size)
        for (address in public) assertEquals(address, 1, problemsOf(plain(address)).size)
        assertEquals(public, Xray.complaints((local + public).associateWith(::plain)).keys.toList())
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
