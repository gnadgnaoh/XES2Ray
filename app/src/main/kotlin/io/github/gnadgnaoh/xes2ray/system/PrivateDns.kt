package io.github.gnadgnaoh.xes2ray.system

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Build
import android.provider.Settings
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.model.Library
import java.net.Inet6Address

/**
 * The provider for private DNS, if the user has chosen one. Then Android asks nobody else for names. The
 * network with these [properties] may not know yet: Android 17 does not tell about a new one.
 */
fun Context.provider(properties: LinkProperties): String? {
    if (Build.VERSION.SDK_INT < 28) return null
    return properties.privateDnsServerName ?: setting("private_dns_specifier").takeIf { setting("private_dns_mode") == "hostname" }
}

private fun Context.setting(name: String): String? = try {
    Settings.Global.getString(contentResolver, name)
} catch (_: SecurityException) {
    // These are not a part of what Android promises to apps.
    null
}

/**
 * Whom to ask for what has to be found before there is a proxy: the DNS servers of the network. Our own core
 * cannot ask Android, and a provider for private DNS may be reached only through the proxy. Addresses that
 * only hold for one interface end with its number.
 */
fun resolvers(properties: LinkProperties): List<String> = properties.dnsServers.mapNotNull { address ->
    val text = address.hostAddress?.substringBefore('%')
    if (address !is Inet6Address || !address.isLinkLocalAddress) text else "$text%${address.scopeId}".takeIf { address.scopeId != 0 }
}

/** What this app uses now, which is never our own VPN. */
val Context.network: LinkProperties?
    get() = getSystemService(ConnectivityManager::class.java).run { getLinkProperties(activeNetwork) }

/** What xes2rayd has to do on this phone. Whoever has chosen a provider wants the addresses to come from there. */
fun Context.planOf(library: Library): Plan? = Plan.of(library, privateDns = hasProvider())

/** Whether the user has chosen a provider for private DNS. There need not be a network to tell. */
private fun Context.hasProvider() = Build.VERSION.SDK_INT >= 28 &&
    (setting("private_dns_mode")?.let { it == "hostname" } ?: (network?.privateDnsServerName != null))
