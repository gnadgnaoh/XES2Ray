package io.github.gnadgnaoh.xes2ray.system

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Build
import java.net.InetAddress

/** The provider for private DNS, if the user has chosen one. Then Android asks nobody else for names. */
val LinkProperties.provider: String? get() = if (Build.VERSION.SDK_INT >= 28) privateDnsServerName else null

/**
 * Whom to ask for what has to be found before there is a proxy, as the provider may be reached only
 * through it: the DNS servers of the network. Empty if Android asks them anyway.
 */
val LinkProperties.resolvers: List<String>
    // Xray cannot use addresses that are only complete with the name of an interface.
    get() = if (provider == null) emptyList() else dnsServers.filterNot(InetAddress::isLinkLocalAddress).mapNotNull(InetAddress::getHostAddress)

/** What this app uses now, which is never our own VPN. */
val Context.network: LinkProperties?
    get() = getSystemService(ConnectivityManager::class.java).run { getLinkProperties(activeNetwork) }
