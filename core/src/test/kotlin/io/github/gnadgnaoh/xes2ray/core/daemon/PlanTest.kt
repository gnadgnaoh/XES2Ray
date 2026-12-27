package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.PrettyJson
import io.github.gnadgnaoh.xes2ray.core.assertSameAsFile
import io.github.gnadgnaoh.xes2ray.core.complaint
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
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
            // Xray only talks to private addresses without encryption.
            "settings" to json("address" to address, "port" to port, "id" to "00000000-0000-4000-8000-000000000001"),
        ),
    )

    private val servers = listOf(server("a", 8001), server("b", 8002))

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
            )
            for ((name, plan) in plans) {
                // Only our core goes on with another server by itself.
                val cores = if (name == "pair") listOf(Core.Xes2ray) else Core.entries
                for (core in cores) assertNull("$mode $core $name", complaint(core, plan.config))
            }
            val text = PrettyJson.encodeToString(JsonObject(plans.mapValues { PrettyJson.encodeToJsonElement(it.value) })) + "\n"
            assertSameAsFile("../daemon/tests/plans/${mode.name.lowercase()}.json", text)
        }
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
            for (core in Core.entries) assertNull("$mode $core", complaint(core, changed.config))
            // Or the daemon would not hear about it.
            assertNotEquals(plan.id, changed.id)
            fun sniffing(plan: Plan) = plan.config.getValue("inbounds").jsonArray.mapNotNull { it.jsonObject["sniffing"]?.jsonObject }
            assertTrue(sniffing(plan).run { isNotEmpty() && none { "routeOnly" in it } })
            assertTrue(sniffing(changed).all { it["routeOnly"] == JsonPrimitive(true) })
        }
    }
}
