package io.github.gnadgnaoh.xes2ray.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.system.resolvers
import java.io.Closeable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.JsonObject

/** The network that Android gives to this app. It is never our own VPN, as the app is not in there. */
class DefaultNetwork(context: Context) : ConnectivityManager.NetworkCallback(), Closeable {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val news = MutableStateFlow<JsonObject?>(null)
    private var kind = ""

    /** As xes2rayd wants to hear about it, or null if there has not been one yet. */
    val current: StateFlow<JsonObject?> = news.asStateFlow()

    init {
        manager.registerDefaultNetworkCallback(this, Handler(Looper.getMainLooper()))
    }

    override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
        kind = when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
            else -> "wired"
        }
    }

    /** For a new network this comes last. Without one everything stays as it is. */
    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
        news.value = json(
            "interface" to properties.interfaceName, "kind" to kind,
            // The upper half is the number that also netd uses.
            "id" to (network.networkHandle ushr 32), "dns" to properties.resolvers,
        )
    }

    override fun close() = manager.unregisterNetworkCallback(this)
}
