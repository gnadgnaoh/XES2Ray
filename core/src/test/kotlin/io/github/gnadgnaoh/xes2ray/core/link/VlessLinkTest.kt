package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.schema.problemsOf
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

const val ID = "11111111-2222-4333-8444-555555555555"
const val REALITY_KEY = "BpZDkh1sHB0-dkQkXkpU2QC5GwIbSyrmYyLdHx1jUwg"

fun jsonOf(text: String): JsonObject = AppJson.parseToJsonElement(text).jsonObject

class VlessLinkTest {
    @Test
    fun `websocket through a CDN address`() {
        val server = VlessLink.read(
            "vless://$ID@203.0.113.9:443?type=ws&encryption=none&security=tls&path=%2Fvless&host=a.example.com&sni=a.example.com#Free%20WS",
        )
        assertEquals("Free WS", server.name)
        assertEquals(
            jsonOf(
                """{"protocol":"vless","settings":{"address":"203.0.113.9","port":443,"id":"$ID"},
                "streamSettings":{"network":"ws","security":"tls","wsSettings":{"host":"a.example.com","path":"/vless"},
                "tlsSettings":{"serverName":"a.example.com"}}}""",
            ),
            server.outbound,
        )
        assertTrue(server.notes.isEmpty())
        assertTrue(problemsOf(server.outbound).isEmpty())
    }

    @Test
    fun `xhttp options in extra are unwrapped, also inside the download route`() {
        val extra = encode(
            """{"mode":"packet-up","xPaddingBytes":"100-1000","xmux":{"maxConcurrency":"16-32"},"downloadSettings":{"address":"b.example.com",
            "port":443,"network":"splithttp","security":"tls","tlsSettings":{"serverName":"b.example.com"},
            "splithttpSettings":{"path":"/x","extra":{"xmux":{"maxConnections":2}}}}}""",
        )
        val server = VlessLink.read("vless://$ID@a.example.com:443?type=splithttp&security=tls&path=%2Fx&mode=auto&extra=$extra#x")
        assertEquals(
            jsonOf(
                """{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/x","xPaddingBytes":"100-1000","xmux":{"maxConcurrency":"16-32"},
                "downloadSettings":{"address":"b.example.com","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"b.example.com"},
                "xhttpSettings":{"path":"/x","xmux":{"maxConnections":2}}}}}""",
            ),
            server.outbound["streamSettings"],
        )
    }

    @Test
    fun `reality with vision`() {
        val server = VlessLink.read(
            "vless://$ID@[2001:db8::1]:8443?type=tcp&security=reality&sni=www.example.com&fp=firefox&pbk=$REALITY_KEY=&sid=0123abcd&spx=%2F&flow=xtls-rprx-vision",
        )
        assertEquals("2001:db8::1", server.name)
        assertEquals(
            jsonOf(
                """{"protocol":"vless","settings":{"address":"2001:db8::1","port":8443,"id":"$ID","flow":"xtls-rprx-vision"},
                "streamSettings":{"security":"reality","realitySettings":{"serverName":"www.example.com","fingerprint":"firefox",
                "publicKey":"$REALITY_KEY","shortId":"0123abcd","spiderX":"/"}}}""",
            ),
            server.outbound,
        )
        assertTrue(problemsOf(server.outbound).isEmpty())
    }

    @Test
    fun `the web host stands in for a missing SNI`() {
        val server = VlessLink.read("vless://$ID@203.0.113.9?type=ws&security=tls&host=a.example.com")
        assertEquals("a.example.com", server.outbound.getValue("streamSettings").jsonObject.getValue("tlsSettings").jsonObject["serverName"].toString().trim('"'))
        assertEquals("443", server.outbound.getValue("settings").jsonObject["port"].toString())
    }

    @Test
    fun `old mKCP header and seed become finalmask`() {
        val server = VlessLink.read("vless://$ID@192.168.1.5:9000?type=kcp&headerType=wechat-video&seed=abc")
        assertEquals(
            jsonOf("""{"udp":[{"type":"mkcp-legacy","settings":{"value":"abc"}},{"type":"mkcp-legacy","settings":{"header":"wechat"}}]}"""),
            server.outbound.getValue("streamSettings").jsonObject["finalmask"],
        )
    }

    @Test
    fun `a fake SNI of other apps becomes finalmask`() {
        fun masks(query: String): Any? {
            val server = VlessLink.read("vless://$ID@a.example.com:443?type=xhttp&security=tls&sni=b.example.com&$query")
            assertEquals(emptyMap<String, String>(), server.extras)
            assertEquals(emptyList<Any>(), problemsOf(server.outbound))
            return server.outbound.getValue("streamSettings").jsonObject["finalmask"]
        }
        assertEquals(
            jsonOf("""{"tcp":[{"type":"fakehello","settings":{"sni":"c.example.com","way":"ttl","ttl":5}}]}"""),
            masks("alpn=h2&spoof=c.example.com&spoofMethod=decoy222&spoofCount=1&spoofTTL=5"),
        )
        assertEquals(
            jsonOf("""{"tcp":[{"type":"fakehello","settings":{"sni":"c.example.com"}}]}"""),
            masks("alpn=h2&spoof=c.example.com&spoofMethod=wrong-sequence"),
        )
        for (way in listOf("timestamp", "md5", "ack", "checksum")) {
            assertEquals(
                jsonOf("""{"tcp":[{"type":"fakehello","settings":{"sni":"c.example.com","way":"$way"}}]}"""),
                masks("alpn=h2&spoof=c.example.com&spoofMethod=wrong-$way&spoofTTL=5"),
            )
        }
        assertEquals(
            jsonOf("""{"udp":[{"type":"fakequic","settings":{"sni":"c.example.com","way":"ttl","ttl":5}}]}"""),
            masks("alpn=h3&spoof=c.example.com&spoofMethod=decoy222&spoofCount=1&spoofTTL=5"),
        )
        assertEquals(
            jsonOf("""{"udp":[{"type":"fakequic","settings":{"sni":"c.example.com","count":2}}]}"""),
            masks("alpn=h3&spoof=c.example.com&spoofMethod=wrong-sequence&spoofCount=2&spoofTTL=5"),
        )
    }

    @Test
    fun `allowInsecure is dropped with a note`() {
        val server = VlessLink.read("vless://$ID@a.example.com:443?type=tcp&security=tls&allowInsecure=1&foo=bar")
        assertEquals(1, server.notes.size)
        assertEquals(mapOf("foo" to "bar"), server.extras)
        assertTrue("allowInsecure" !in server.outbound.toString())
    }

    @Test
    fun `links that cannot work are refused`() {
        for (link in listOf("vless://a.example.com:443", "vless://$ID@a.example.com:99999", "vless://$ID@a.example.com:443?type=quic", "vless://$ID@a.example.com:443?type=xhttp&extra=%7B")) {
            assertThrows(link, BadLink::class.java) { VlessLink.read(link) }
        }
    }

    @Test
    fun `reading a written link gives the same server`() {
        val links = listOf(
            "vless://$ID@a.example.com:443?type=xhttp&security=tls&path=%2Fa%20b&host=h.example.com&mode=stream-one&alpn=h3%2Ch2&fp=chrome&ech=AF7%2BDQ",
            "vless://$ID@a.example.com:443?type=grpc&security=reality&serviceName=s&mode=multi&pbk=$REALITY_KEY&sni=x.example.com",
            "vless://$ID@10.0.0.1:80?type=tcp&headerType=http&host=a.com,b.com&path=/x,/y",
            "vless://$ID@a.example.com:443?type=httpupgrade&security=tls&path=/up?ed=2048&pcs=${"ab".repeat(32)}&vcn=a.com",
            "vless://$ID@a.example.com:443?type=kcp&security=tls&seed=%E1%BA%A1&mtu=1200&tti=20",
            "vless://$ID@a.example.com:443?type=tcp&security=tls&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%7D%5D%7D",
        )
        for (link in links) {
            val first = VlessLink.read(link)
            val second = VlessLink.read(VlessLink.write("Tên có dấu #1", first.outbound))
            assertEquals(link, first.outbound, second.outbound)
            assertEquals("Tên có dấu #1", second.name)
            assertEquals(emptyList<String>(), VlessLink.lostBy(first.outbound))
        }
    }

    @Test
    fun `settings a link cannot carry are named`() {
        val outbound = jsonOf(
            """{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"$ID","multiplex":{"maxInnerConns":8}},
            "streamSettings":{"network":"ws","security":"tls","sockopt":{"tcpUserTimeout":10000},"wsSettings":{"path":"/a","headers":{"X":"y"}},
            "tlsSettings":{"serverName":"a.example.com"}}}""",
        )
        assertEquals(listOf("settings.multiplex", "streamSettings.sockopt", "streamSettings.wsSettings.headers"), VlessLink.lostBy(outbound))
    }
}
