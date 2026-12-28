package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Networks
import io.github.gnadgnaoh.xes2ray.core.model.OtherVpn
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
    /** Whether apps have no internet when the proxy fails. */
    val strict: Boolean,
    val autostart: Boolean,
    /** How it gets along with a VPN of another app. */
    val together: OtherVpn = OtherVpn.Through,
    /** What takes the place of the above in some networks. */
    val specials: List<Special> = emptyList(),
) {
    /** A network is known by the [carrier] of the SIM card, or by the name of the [wifi]. */
    @Serializable
    data class Special(
        val carrier: String?,
        val wifi: String?,
        val name: String,
        val config: JsonObject,
        val ipv6: Boolean,
        val quic: Boolean,
        val strict: Boolean,
        /** Whether not even the VPN of another app gets past the server. */
        val only: Boolean,
    )

    private fun withId() = copy(id = digest(AppJson.encodeToString(copy(id = ""))))

    companion object {
        /** What the user has chosen, or null without a server. */
        fun of(library: Library, privateDns: Boolean = false): Plan? {
            val server = library.server ?: return null
            fun plan(settings: Settings, server: Server, standIns: List<Server>): Plan {
                // What apps get must not depend on which of them is in use.
                val reachesIpv6 = (standIns + server).all { library.checks[it.id]?.ipv6 == true }
                return of(settings, server, library.servers, reachesIpv6, privateDns, standIns)
            }
            val specials = library.settings.specials.mapNotNull { special ->
                val own = library.servers.find { it.id == special.server } ?: return@mapNotNull null
                // Whoever pays for everything else does not want it to find another way.
                val settings = library.settings.run { if (special.only) copy(pushDirect = false, whenDown = WhenDown.Block) else this }
                plan(settings, own, if (special.only) emptyList() else library.standInsFor(own.id)).run {
                    Special(special.carrier.ifEmpty { null }, special.wifi.ifEmpty { null }, name, config, ipv6, quic, strict, special.only)
                }
            }
            return plan(library.settings, server, library.standIns).copy(specials = specials).withId()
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
            val config = CoreConfig(settings, servers, ipv6)
            return Plan(
                name = server.name,
                config = config.of(server, standIns).let { if (privateDns) withoutNames(it) else it },
                mode = settings.mode,
                networks = settings.networks,
                directWifi = settings.directWifi.sorted(),
                apps = settings.apps.sorted(),
                onlyApps = settings.appFilter == AppFilter.Include,
                hotspot = settings.hotspot,
                ipv6 = ipv6,
                quic = (standIns + server).all(config::allowsQuic),
                strict = settings.whenDown == WhenDown.Block,
                autostart = settings.autostart,
                together = settings.otherVpn,
            ).withId()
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
