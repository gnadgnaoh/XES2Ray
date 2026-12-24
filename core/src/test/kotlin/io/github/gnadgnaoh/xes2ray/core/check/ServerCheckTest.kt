package io.github.gnadgnaoh.xes2ray.core.check

import com.sun.net.httpserver.HttpServer
import io.github.gnadgnaoh.xes2ray.core.Xray
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.realCores
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.Channels
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.schedule
import kotlin.concurrent.thread
import kotlinx.serialization.json.JsonObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import org.junit.runners.Parameterized.Parameters

/** Tries servers that run on this computer, with each [core]. The internet behind them is a small web server. */
@RunWith(Parameterized::class)
class ServerCheckTest(private val core: Core) {
    private val directory = kotlin.io.path.createTempDirectory("check").toFile()
    private val web = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    private val processes = mutableListOf<Process>()
    private val ports = List(3) { ServerSocket(0).use { it.localPort } }

    @Before
    fun startServers() {
        web.createContext("/generate_204") { it.sendResponseHeaders(204, -1) }
        web.createContext("/cdn-cgi/trace") {
            val place = "fl=1\nip=203.0.113.5\nloc=VN\n".encodeToByteArray()
            it.sendResponseHeaders(200, place.size.toLong())
            it.responseBody.use { body -> body.write(place) }
        }
        web.start()
        fun entrance(port: Int, tag: String, stream: JsonObject) = json(
            "tag" to tag, "listen" to "127.0.0.1", "port" to port, "protocol" to "vless",
            "settings" to json("clients" to listOf(json("id" to ID)), "decryption" to "none"), "streamSettings" to stream,
        )
        val internet = "127.0.0.1:${web.address.port}"
        processes += Xray.program.run(
            json(
                "log" to json("loglevel" to "none"),
                "inbounds" to listOf(
                    entrance(ports[0], "all", json("network" to "raw")),
                    entrance(ports[1], "ipv4", json("network" to "ws", "wsSettings" to json("path" to "/right"))),
                ),
                "outbounds" to listOf(
                    json("protocol" to "freedom", "settings" to json("redirect" to internet, "firewall" to listOf(json("action" to "allow")))),
                    json("tag" to "here", "protocol" to "freedom", "settings" to json("firewall" to listOf(json("action" to "allow")))),
                    json("tag" to "nowhere", "protocol" to "freedom", "settings" to json("firewall" to listOf(json("action" to "block")))),
                ),
                "routing" to json(
                    "rules" to listOf(
                        json("ip" to listOf("127.0.0.1"), "outboundTag" to "here"),
                        json("inboundTag" to listOf("ipv4"), "domain" to listOf("full:ipv6.google.com"), "outboundTag" to "nowhere"),
                    ),
                ),
            ),
        ) {}
        eventually { ports.take(2).forEach { Socket("127.0.0.1", it).close() } }
    }

    @After
    fun stop() {
        web.stop(0)
        processes.forEach(Process::destroy)
        directory.deleteRecursively()
    }

    private fun server(id: String, port: Int, query: String, user: String = ID, via: String? = null, address: String = "127.0.0.1") =
        Server(id, id, VlessLink.read("vless://$user@$address:$port?$query").outbound, via = via)

    private fun check(servers: List<Server>, resolvers: List<String> = emptyList()): Map<String, Check> {
        val results = ConcurrentHashMap<String, Check>()
        val config = XrayConfig(Settings(), servers, ipv6 = true)
        ServerChecks(realCores, ::connect).run(servers, config, core, File(directory, "door"), resolvers) { server, check -> results[server.id] = check }
        return results
    }

    private fun connect(door: String, limit: Int): Line {
        val channel = SocketChannel.open(StandardProtocolFamily.UNIX)
        channel.connect(UnixDomainSocketAddress.of(door))
        val timer = java.util.Timer(true)
        timer.schedule(limit.toLong()) { channel.close() }
        return object : Line {
            override val input = Channels.newInputStream(channel)
            override val output = Channels.newOutputStream(channel)
            override fun close() {
                timer.cancel()
                channel.close()
            }
        }
    }

    private fun eventually(action: () -> Unit) {
        repeat(200) {
            try {
                return action()
            } catch (_: IOException) {
                Thread.sleep(20)
            }
        }
        action()
    }

    @Test
    fun `it tells how well servers work`() {
        val near = server("near", ports[0], "type=tcp")
        val checks = check(listOf(near, server("old", ports[1], "type=ws&path=%2Fright"), server("far", ports[0], "type=tcp", via = "old")))
        for ((name, check) in checks) {
            assertNull(name, check.details)
            assertNull(name, check.problem)
            assertTrue(name, check.delay!! <= check.opening!!)
            assertEquals(name, "VN", check.country)
        }
        assertEquals(mapOf("near" to true, "old" to false, "far" to true), checks.mapValues { it.value.ipv6 })
    }

    /** Says that every name belongs to this computer, except those that never exist. Ends with [questions]. */
    private fun answer(questions: DatagramSocket) {
        val packet = DatagramPacket(ByteArray(512), 512)
        while (true) {
            try {
                questions.receive(packet)
            } catch (_: IOException) {
                return
            }
            // There may be more after the question, which ends with its type and class.
            val end = (12..<packet.length).first { packet.data[it] == 0.toByte() } + 5
            val isKnown = "invalid" !in packet.data.decodeToString(12, end)
            val address = if (isKnown && packet.data[end - 3] == 1.toByte()) byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1) else byteArrayOf()
            val head = packet.data.copyOf(end)
            val code = if (isKnown) 0x80 else 0x83
            byteArrayOf(0x81.toByte(), code.toByte(), 0, 1, 0, (address.size / 16).toByte(), 0, 0, 0, 0).copyInto(head, 2)
            questions.send(DatagramPacket(head + address, end + address.size, packet.socketAddress))
        }
    }

    @Test
    fun `servers are found without the help of the system`() {
        DatagramSocket(0, InetAddress.getLoopbackAddress()).use { questions ->
            thread(isDaemon = true) { answer(questions) }
            // The first one never answers.
            val resolvers = listOf(ports[2], questions.localPort).map { "udp://127.0.0.1:$it" }
            val address = "server.lab.internal"
            val stranger = server("stranger", ports[0], "type=tcp", user = "99999999-0000-4000-8000-000000000000", address = address)
            val checks = check(listOf(server("named", ports[0], "type=tcp", address = address), stranger), resolvers)
            assertNull(checks.getValue("named").details)
            assertEquals("VN", checks.getValue("named").country)
            val problem = checks.getValue("stranger").problem?.en.orEmpty()
            assertTrue(problem, "user ID" in problem)
        }
    }

    @Test
    fun `it tells when no DNS server answers`() {
        val silent = listOf("udp://127.0.0.1:${ports[2]}")
        DatagramSocket(ports[2], InetAddress.getLoopbackAddress()).use {
            val servers = listOf("type=tcp", "type=xhttp&security=tls&alpn=h2", "type=xhttp&security=tls&alpn=h3").mapIndexed { i, query ->
                server("$i", ports[0], query, address = "server.lab.internal")
            }
            for ((name, check) in check(servers, silent)) assertTrue("$name: $check", "DNS server" in check.problem?.en.orEmpty())
        }
    }

    @Test
    fun `it tells what is wrong`() {
        val servers = listOf(
            server("port", ports[2], "type=tcp"),
            server("name", 443, "type=tcp", address = "nothing.invalid"),
            server("user", ports[0], "type=tcp", user = "99999999-0000-4000-8000-000000000000"),
            server("path", ports[1], "type=ws&path=%2Fwrong"),
            server("tls", ports[0], "type=tcp&security=tls&sni=a.example.com"),
            // With this one, a core does not even start.
            server("nonsense", ports[0], "type=tcp&encryption=nonsense"),
        )
        val checks = DatagramSocket(0, InetAddress.getLoopbackAddress()).use { questions ->
            thread(isDaemon = true) { answer(questions) }
            check(servers, listOf("udp://127.0.0.1:${questions.localPort}"))
        }
        assertTrue(checks.values.all { it.delay == null })
        val problems = mapOf(
            "port" to "Nothing listens there", "name" to "was not found", "user" to "user ID", "path" to "error 404", "tls" to "connection breaks",
            "nonsense" to "does not accept",
        )
        for ((name, words) in problems) {
            val problem = checks.getValue(name).problem?.en.orEmpty()
            assertTrue("$name: $problem", words in problem)
        }
    }

    private companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun cores() = Core.entries
    }
}
