package io.github.gnadgnaoh.xes2ray.core.config

import com.sun.net.httpserver.HttpServer
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.realCores
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import org.junit.runners.Parameterized.Parameters

/** Opens connections through each [core], to see which rule they get. */
@RunWith(Parameterized::class)
class RoutingTest(private val core: Core) {
    @Test
    fun `rules with addresses hold for connections known by name`() {
        val here = InetAddress.getByName("127.0.0.1")
        val web = HttpServer.create(InetSocketAddress(here, 0), 0)
        web.createContext("/") { it.sendResponseHeaders(204, -1) }
        web.start()
        val url = URI("http://localhost:${web.address.port}/").toURL()
        try {
            for ((address, way) in listOf("127.0.0.0/8" to "direct", "10.0.0.0/8" to "proxy")) {
                val rules = listOf(Rule(ips = listOf(address), to = Route.Direct))
                withCore(Settings(Mode.Tun2socks, rules = rules, dns = Dns(hosts = mapOf("localhost" to "127.0.0.1")))) { proxy ->
                    val connection = url.openConnection(proxy) as HttpURLConnection
                    val found = try {
                        if (connection.responseCode == 204) "direct" else "something else"
                    } catch (_: IOException) {
                        "proxy"
                    }
                    assertEquals(address, way, found)
                }
            }
        } finally {
            web.stop(0)
        }
    }

    /** Nobody is at the address of the proxy server. */
    private fun withCore(settings: Settings, use: (Proxy) -> Unit) {
        val port = ServerSocket(0).use { it.localPort }
        val server = Server("a", "a", VlessLink.read("vless://$ID@127.0.0.1:9").outbound)
        val config = XrayConfig(settings, listOf(server), ipv6 = true).of(server)
        val entrance = config.getValue("inbounds").jsonArray.map { it.jsonObject }.single { it.getValue("protocol").jsonPrimitive.content == "socks" }
        val changes = json("inbounds" to listOf(JsonObject(entrance + json("port" to port))))
        val process = realCores.of(core).run(JsonObject(config - "api" - "metrics" + changes)) {}
        try {
            while (process.isAlive) {
                try {
                    Socket("127.0.0.1", port).close()
                    break
                } catch (_: IOException) {
                    Thread.sleep(20)
                }
            }
            use(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
        } finally {
            process.destroy()
        }
    }

    private companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun cores() = Core.entries
    }
}
