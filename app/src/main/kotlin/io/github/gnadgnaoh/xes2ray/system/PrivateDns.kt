package io.github.gnadgnaoh.xes2ray.system

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Build
import android.provider.Settings
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import java.net.InetAddress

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
 * Whom to ask for what has to be found before there is a proxy, as the provider may be reached only
 * through it: the DNS servers of the network. Empty if Android asks them anyway.
 */
fun Context.resolvers(properties: LinkProperties): List<String> {
    if (provider(properties) == null) return emptyList()
    // Xray cannot use addresses that are only complete with the name of an interface.
    return properties.dnsServers.filterNot(InetAddress::isLinkLocalAddress).mapNotNull(InetAddress::getHostAddress)
}

/** What this app uses now, which is never our own VPN. */
val Context.network: LinkProperties?
    get() = getSystemService(ConnectivityManager::class.java).run { getLinkProperties(activeNetwork) }

/** Whoever has chosen a provider wants the addresses to come from there. */
fun Context.fit(plan: Plan): Plan {
    val provider = network?.let(::provider) ?: return plan
    note("names are up to $provider")
    return plan.withPrivateDns()
}
