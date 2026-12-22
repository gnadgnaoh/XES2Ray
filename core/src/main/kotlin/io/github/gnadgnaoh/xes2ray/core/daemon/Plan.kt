package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.config.XrayConfig
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Networks
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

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
        fun of(library: Library): Plan? = library.server?.let { of(library.settings, it, library.servers, library.checks[it.id]?.ipv6) }

        /** [reachesIpv6] tells whether [server] can connect to IPv6 addresses, as far as that is known. */
        fun of(settings: Settings, server: Server, servers: List<Server>, reachesIpv6: Boolean?): Plan {
            // Not knowing it is no reason to try: apps would wait for each address in vain.
            val ipv6 = settings.ipv6.or(reachesIpv6 == true)
            val config = XrayConfig(settings, servers, ipv6)
            val plan = Plan(
                name = server.name,
                config = config.of(server),
                mode = settings.mode,
                networks = settings.networks,
                apps = settings.apps.sorted(),
                onlyApps = settings.appFilter == AppFilter.Include,
                hotspot = settings.hotspot,
                ipv6 = ipv6,
                quic = config.allowsQuic(server),
                directPorts = if (settings.pushDirect) listOf(XrayConfig.PUSH_PORTS.replace('-', ':')) else emptyList(),
                strict = settings.whenDown == WhenDown.Block,
                autostart = settings.autostart,
            )
            return plan.copy(id = digest(AppJson.encodeToString(plan)))
        }

        private fun digest(text: String): String =
            MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).copyOf(8).toHexString()
    }
}
