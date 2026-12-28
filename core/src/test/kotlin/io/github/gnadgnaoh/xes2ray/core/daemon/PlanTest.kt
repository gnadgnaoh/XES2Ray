package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.PrettyJson
import io.github.gnadgnaoh.xes2ray.core.assertSameAsFile
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.Special
import io.github.gnadgnaoh.xes2ray.core.realCore
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PlanTest {
    private fun server(name: String, port: Int, address: String = "10.77.0.1") = Server(
        id = name,
        name = name,
        outbound = json(
            "protocol" to "vless",
            "settings" to json("address" to address, "port" to port, "id" to "00000000-0000-4000-8000-000000000001"),
        ),
    )

    private val servers = listOf(server("a", 8001), server("b", 8002))

    private fun library(settings: Settings) = Library(servers, selected = "a", settings = settings)

    /** The simulator in the daemon's tests runs with these plans, so that it tests what the app really asks for. */
    @Test
    fun `the simulator has the plans of this app`() {
        for (mode in Mode.entries) {
            val settings = Settings(
                mode = mode, apps = setOf("com.bank"), ipv6 = Auto.On, quic = Auto.On,
                dns = Dns(hosts = mapOf("xes2ray.test" to "10.9.8.7")),
            )
            // For a phone with private DNS. Somebody has to know where the server is before there is a proxy.
            val named = server("named", 8001, "server.lab.internal")
            val plans = mapOf(
                "a" to Plan.of(settings, servers[0], servers, null),
                "b" to Plan.of(settings, servers[1], servers, null),
                "named" to Plan.of(settings, named, servers + named, null, privateDns = true),
                "careful" to Plan.of(settings.copy(ipv6 = Auto.Auto, quic = Auto.Auto), servers[0], servers, null),
                "pair" to Plan.of(settings, servers[0], servers, null, standIns = listOf(servers[1])),
                "special" to Plan.of(library(settings.copy(specials = listOf(Special("45204", name = "Viettel", server = "b")))))!!,
            )
            for ((name, plan) in plans) for (config in plan.specials.map { it.config } + plan.config) assertNull("$mode $name", realCore.complaint(config))
            val text = PrettyJson.encodeToString(JsonObject(plans.mapValues { PrettyJson.encodeToJsonElement(it.value) })) + "\n"
            assertSameAsFile("../daemon/tests/plans/${mode.name.lowercase()}.json", text)
        }
    }

    @Test
    fun `a network can have a server of its own`() {
        val settings = Settings(mode = Mode.Vpn, standIns = true, specials = listOf(Special("45204", server = "b"), Special(wifi = "Home", server = "gone")))
        val usual = Plan.of(library(settings))!!
        // Without that server the network is like any other.
        val own = usual.specials.single()
        assertEquals(listOf("45204", null, "b"), listOf(own.carrier, own.wifi, own.name))
        fun text(config: JsonObject, part: String) = config.getValue(part).toString()
        fun JsonObject.hasServer(id: String) = "\"px-$id\"" in text(this, "outbounds")
        // Nothing gets past this server: no other one stands in, and Google's push connection goes there, too.
        assertTrue(own.strict && own.only && own.config.hasServer("b") && !own.config.hasServer("a"))
        assertFalse("5228" in text(own.config, "routing"))
        assertTrue(!usual.strict && usual.config.hasServer("a") && usual.config.hasServer("b") && "5228" in text(usual.config, "routing"))

        val loose = Plan.of(library(settings.copy(specials = listOf(settings.specials[0].copy(only = false)))))!!
        val open = loose.specials.single()
        assertTrue(!open.strict && !open.only && open.config.hasServer("a") && "5228" in text(open.config, "routing"))
        assertNotEquals(usual.id, loose.id)
        assertEquals(usual.id, Plan.of(library(settings))!!.id)
        assertNull(realCore.complaint(own.config))
    }

    @Test
    fun `ipv6 is only offered through servers that have it`() {
        fun ipv6(wanted: Auto, reaches: Boolean?) = Plan.of(Settings(ipv6 = wanted), servers[0], servers, reaches).ipv6
        assertTrue(ipv6(Auto.Auto, true))
        assertFalse(ipv6(Auto.Auto, false))
        assertFalse(ipv6(Auto.Auto, null))
        assertTrue(ipv6(Auto.On, false))
        assertFalse(ipv6(Auto.Off, true))
    }

    @Test
    fun `with private DNS the app decides on the address`() {
        for (mode in Mode.entries) {
            val plan = Plan.of(Settings(mode = mode), servers[0], servers, null)
            val changed = Plan.of(Settings(mode = mode), servers[0], servers, null, privateDns = true)
            assertNull("$mode", realCore.complaint(changed.config))
            // Or the daemon would not hear about it.
            assertNotEquals(plan.id, changed.id)
            fun sniffing(plan: Plan) = plan.config.getValue("inbounds").jsonArray.mapNotNull { it.jsonObject["sniffing"]?.jsonObject }
            assertTrue(sniffing(plan).run { isNotEmpty() && none { "routeOnly" in it } })
            assertTrue(sniffing(changed).all { it["routeOnly"] == JsonPrimitive(true) })
        }
    }
}
