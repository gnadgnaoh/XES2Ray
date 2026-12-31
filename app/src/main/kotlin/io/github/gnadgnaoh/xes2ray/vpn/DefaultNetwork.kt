package io.github.gnadgnaoh.xes2ray.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.system.carrierOf
import io.github.gnadgnaoh.xes2ray.system.note
import io.github.gnadgnaoh.xes2ray.system.resolvers
import java.io.Closeable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.JsonObject

/** The network that the phone would use without our VPN. Everything we send goes there. */
class DefaultNetwork(private val context: Context) : ConnectivityManager.NetworkCallback(), Closeable {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var pendingEmit: Runnable? = null
    private val news = MutableStateFlow<JsonObject?>(null)
    private var kind = ""
    private var carrier: String? = null
    private var lastNetwork: Network? = null
    private var lastProperties: LinkProperties? = null

    /** As xes2rayd wants to hear about it, or null if there has not been one yet. */
    val current: StateFlow<JsonObject?> = news.asStateFlow()

    @Volatile var latestNetwork: Network? = null
        private set

    init {
        // What does not ask for a VPN gets something else. Of several networks it is the best one.
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        when {
            Build.VERSION.SDK_INT >= 31 -> manager.registerBestMatchingNetworkCallback(request, this, handler)
            // Since this version whoever has a VPN is told that this is their default network.
            Build.VERSION.SDK_INT >= 28 -> manager.requestNetwork(request, this, handler)
            else -> manager.registerDefaultNetworkCallback(this, handler)
        }
    }

    override fun onAvailable(network: Network) {
        latestNetwork = network
        note("the default network is $network")
    }

    override fun onLost(network: Network) {
        if (latestNetwork == network) latestNetwork = null
        note("the default network was $network, and now there is none")
    }

    override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
        kind = when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
            else -> "wired"
        }
        carrier = context.carrierOf(capabilities)
        val properties = lastProperties
        if (network == lastNetwork && properties != null) {
            emit(network, properties)
        }
    }

    /** For a new network this comes last. Without one everything stays as it is. */
    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
        latestNetwork = network
        lastNetwork = network
        lastProperties = properties
        emit(network, properties)
    }

    private fun emit(network: Network, properties: LinkProperties) {
        val snapshot = json(
            "interface" to properties.interfaceName, "kind" to kind, "carrier" to carrier,
            // The upper half is the number that also netd uses.
            "id" to (network.networkHandle ushr 32), "dns" to resolvers(properties),
        )
        pendingEmit?.let(handler::removeCallbacks)
        if (news.value == null) {
            pendingEmit = null
            news.value = snapshot
            note("the default network is $snapshot: $properties")
        } else {
            val runnable = Runnable {
                pendingEmit = null
                news.value = snapshot
                note("the default network is $snapshot: $properties")
            }
            pendingEmit = runnable
            handler.postDelayed(runnable, 150L)
        }
    }

    override fun close() {
        pendingEmit?.let(handler::removeCallbacks)
        pendingEmit = null
        manager.unregisterNetworkCallback(this)
    }
}
