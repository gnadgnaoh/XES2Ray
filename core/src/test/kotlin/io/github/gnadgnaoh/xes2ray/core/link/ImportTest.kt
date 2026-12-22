package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.obj
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Test

class ImportTest {
    private val link = "vless://$ID@a.example.com:443?type=ws&security=tls&host=a.example.com"

    @Test
    fun `several links, with others in between`() {
        val found = readServers("\n$link#one\nnonsense\ntrojan://x@y:1#two\r\n $link#three \n")
        assertEquals(listOf("one", "three"), found.servers.map { it.name })
        assertEquals(1, found.failures.size)
    }

    @Test
    fun `base64 subscription`() {
        val body = Base64.getMimeEncoder().encodeToString("$link#một\n$link#hai\n".encodeToByteArray())
        assertEquals(listOf("một", "hai"), readServers(body).servers.map { it.name })
    }

    @Test
    fun `whole config with vnext and old names`() {
        val found = readServers(
            """{"remarks":"Nhà","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"a.example.com","port":443,
            "users":[{"id":"$ID","encryption":"none","flow":"","level":8}]}]},"mux":{"enabled":false,"concurrency":-1},
            "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":false,"serverName":"a.example.com"},
            "tcpSettings":{"header":{"type":"none"}},"sockopt":{"dialerProxy":"frag","tcpcongestion":"bbr"}}},{"protocol":"freedom","tag":"direct"}]}""",
        )
        val server = found.servers.single()
        assertEquals("Nhà", server.name)
        assertEquals(1, server.notes.size)
        assertEquals(
            jsonOf(
                """{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"$ID","level":8},
                "streamSettings":{"security":"tls","tlsSettings":{"serverName":"a.example.com"},"sockopt":{"tcpCongestion":"bbr"}}}""",
            ),
            server.outbound,
        )
    }

    @Test
    fun `the former mux object`() {
        fun multiplex(mux: String) = readServers(
            """{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"$ID"},"mux":$mux}""",
        ).servers.single().outbound.obj("settings.multiplex")
        assertEquals(jsonOf("""{"maxInnerConns":8}"""), multiplex("""{"enabled":true}"""))
        assertEquals(jsonOf("""{"xudpMaxInnerConns":16,"xudpProxyUDP443":"allow"}"""), multiplex("""{"enabled":true,"concurrency":-1,"xudpConcurrency":16,"xudpProxyUDP443":"allow"}"""))
        assertEquals(null, multiplex("""{"enabled":true,"concurrency":-1,"xudpConcurrency":-1,"xudpProxyUDP443":"reject"}"""))
        assertEquals(null, multiplex("""{"enabled":false,"concurrency":8}"""))
    }
}
