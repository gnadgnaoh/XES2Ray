package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.PrettyJson
import io.github.gnadgnaoh.xes2ray.core.Xray
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import java.io.File
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.encodeToJsonElement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PlanTest {
    private fun server(name: String, port: Int) = Server(
        id = name,
        name = name,
        outbound = json(
            "protocol" to "vless",
            // Xray only talks to private addresses without encryption.
            "settings" to json("address" to "10.77.0.1", "port" to port, "id" to "00000000-0000-4000-8000-000000000001"),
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
            val plans = mapOf(
                "a" to Plan.of(settings, servers[0], servers, null),
                "b" to Plan.of(settings, servers[1], servers, null),
                "careful" to Plan.of(settings.copy(ipv6 = Auto.Auto, quic = Auto.Auto), servers[0], servers, null),
            )
            for (plan in plans.values) assertNull(Xray.complaint(plan.config))
            val text = PrettyJson.encodeToString(JsonObject(plans.mapValues { PrettyJson.encodeToJsonElement(it.value) })) + "\n"
            val file = File(System.getenv("PLANS"), "${mode.name.lowercase()}.json")
            if (System.getenv("UPDATE_PLANS") == "1") file.writeText(text)
            assertEquals("Set UPDATE_PLANS=1 to update $file", text, file.takeIf(File::exists)?.readText())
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
}
