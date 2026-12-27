package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Networks
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

/** What xes2rayd is asked to do. */
@Serializable
data class Plan(
    /** The daemon tells by this which plan it follows. */
    val id: String = "",
    /** Name of the server, for the status. */
    val name: String,
    val core: Core,
    val config: JsonObject,
    val mode: Mode,
    val networks: Networks,
    /** Names of Wi-Fi networks that do without the proxy. */
    val directWifi: List<String> = emptyList(),
    /** Package names, and whether they are the only apps that use the proxy or the only ones that do not. */
    val apps: List<String>,
    val onlyApps: Boolean,
    val hotspot: Boolean,
    val ipv6: Boolean,
    val quic: Boolean,
    /** TCP ports that never use the proxy. */
    val directPorts: List<String>,
    /** Whether apps have no internet when the proxy fails. */
    val strict: Boolean,
    val autostart: Boolean,
) {
    companion object {
        /** What the user has chosen, or null without a server. */
        fun of(library: Library, privateDns: Boolean = false): Plan? {
            val server = library.server ?: return null
            val standIns = library.standIns
            // What apps get must not depend on which of them is in use.
            val reachesIpv6 = (standIns + server).all { library.checks[it.id]?.ipv6 == true }
            return of(library.settings, server, library.servers, reachesIpv6, privateDns, standIns)
        }

        /**
         * [reachesIpv6] tells whether [server] can connect to IPv6 addresses, as far as that is known, and
         * [privateDns] whether the user has chosen a provider for it. The [standIns] take the place of the
         * server while it does not work.
         */
        fun of(
            settings: Settings,
            server: Server,
            servers: List<Server>,
            reachesIpv6: Boolean?,
            privateDns: Boolean = false,
            standIns: List<Server> = emptyList(),
        ): Plan {
            // Not knowing it is no reason to try: apps would wait for each address in vain.
            val ipv6 = settings.ipv6.or(reachesIpv6 == true)
            val config = XrayConfig(settings, servers, ipv6)
            val plan = Plan(
                name = server.name,
                core = settings.core,
                config = config.of(server, standIns).let { if (privateDns) withoutNames(it) else it },
                mode = settings.mode,
                networks = settings.networks,
                directWifi = settings.directWifi.sorted(),
                apps = settings.apps.sorted(),
                onlyApps = settings.appFilter == AppFilter.Include,
                hotspot = settings.hotspot,
                ipv6 = ipv6,
                quic = (standIns + server).all(config::allowsQuic),
                directPorts = if (settings.pushDirect) listOf(XrayConfig.PUSH_PORTS.replace('-', ':')) else emptyList(),
                strict = settings.whenDown == WhenDown.Block,
                autostart = settings.autostart,
            )
            return plan.copy(id = digest(AppJson.encodeToString(plan)))
        }

        /**
         * Connections go to the very address that private DNS, or that of the browser, has given to the app.
         * Otherwise the server looks up each name again, as the phone may still remember wrong answers of the
         * network.
         */
        private fun withoutNames(config: JsonObject): JsonObject {
            val inbounds = config.getValue("inbounds").jsonArray.map { it.jsonObject }.map { inbound ->
                val sniffing = inbound["sniffing"]?.jsonObject ?: return@map inbound
                JsonObject(inbound + ("sniffing" to JsonObject(sniffing + ("routeOnly" to JsonPrimitive(true)))))
            }
            return JsonObject(config + ("inbounds" to JsonArray(inbounds)))
        }

        private fun digest(text: String): String =
            MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).copyOf(8).toHexString()
    }
}
