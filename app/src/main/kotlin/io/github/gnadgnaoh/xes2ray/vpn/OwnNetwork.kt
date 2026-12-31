package io.github.gnadgnaoh.xes2ray.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import io.github.gnadgnaoh.xes2ray.system.note
import io.github.gnadgnaoh.xes2ray.system.provider
import java.io.Closeable
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.transformLatest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Our VPN, about which Android tells its owner, too. If the user has chosen a provider for private DNS,
 * the VPN counts as valid once this one has answered there. Until then apps find no names.
 */
class OwnNetwork(private val context: Context) : ConnectivityManager.NetworkCallback(), Closeable {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val exists = MutableStateFlow(false)
    private var newest: Network? = null
    private var valid = false
    private var provider: String? = null
    private val waiting = MutableStateFlow<String?>(null)

    /** The provider, if it does not answer although it had enough time. */
    @OptIn(ExperimentalCoroutinesApi::class)
    val silent: Flow<String?> = waiting.transformLatest {
        emit(null)
        if (it != null) {
            delay(PATIENCE)
            emit(it)
        }
    }

    init {
        val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_VPN).removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        manager.registerNetworkCallback(request.build(), this, Handler(Looper.getMainLooper()))
    }

    /** We have just opened it. */
    fun expect() {
        exists.value = true
    }

    /** Waits until Android has noticed that there is none any more. */
    suspend fun awaitEnd() {
        withTimeoutOrNull(MOMENT) { exists.first { !it } }
    }

    /**
     * The provider may be within reach now. Android takes longer and longer breaks between its tries, but
     * starts over when somebody claims that the network works.
     */
    fun hurry() {
        if (waiting.value == null) return
        note("Android has to look again whether ${waiting.value} answers in the VPN")
        manager.reportNetworkConnectivity(newest, true)
    }

    override fun onAvailable(network: Network) {
        note("the VPN is $network")
        exists.value = true
        newest = network
        valid = false
        provider = null
    }

    override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = update(network) {
        valid = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = update(network) { provider = context.provider(properties) }

    override fun onLost(network: Network) = update(network) {
        note("the VPN was $network, and is gone")
        provider = null
        exists.value = false
    }

    private fun update(network: Network, change: () -> Unit) {
        // When the VPN changes, the old one is still there for a moment.
        if (network != newest) return
        val before = valid to provider
        change()
        if (valid to provider != before) note("the VPN is valid: $valid, private DNS is $provider")
        waiting.value = provider.takeIf { !valid }
    }

    override fun close() = manager.unregisterNetworkCallback(this)

    private companion object {
        /** In milliseconds. Usually it takes one or two seconds. */
        const val PATIENCE = 15_000L
        const val MOMENT = 2_000L
    }
}
