package io.github.gnadgnaoh.xes2ray.system

import android.content.Context
import android.net.NetworkCapabilities
import android.net.TelephonyNetworkSpecifier
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager

/** A SIM card, by the codes of the country and the [carrier] who has sold it. Android tells that to everyone. */
data class SimCard(val carrier: String, val name: String)

/** Those in the phone. Before Android 10 only the ones that are used for something are known. */
// Its successor is only there since Android 14, and does the same.
@Suppress("DEPRECATION")
fun Context.simCards(): List<SimCard> {
    val ids = if (Build.VERSION.SDK_INT >= 29) {
        val manager = getSystemService(SubscriptionManager::class.java) ?: return emptyList()
        (0 until MOST).flatMap { manager.getSubscriptionIds(it)?.toList().orEmpty() }
    } else {
        listOf(
            SubscriptionManager.getDefaultDataSubscriptionId(), SubscriptionManager.getDefaultVoiceSubscriptionId(),
            SubscriptionManager.getDefaultSmsSubscriptionId(),
        )
    }
    return ids.distinct().mapNotNull(::simCard).distinctBy { it.carrier }
}

/** The carrier of the SIM card that a network with these [capabilities] uses, or null if it is not a mobile one. */
fun Context.carrierOf(capabilities: NetworkCapabilities): String? {
    if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return null
    val specifier = if (Build.VERSION.SDK_INT >= 30) capabilities.networkSpecifier as? TelephonyNetworkSpecifier else null
    return simCard(specifier?.subscriptionId ?: SubscriptionManager.getDefaultDataSubscriptionId())?.carrier
}

private fun Context.simCard(id: Int): SimCard? {
    if (id == SubscriptionManager.INVALID_SUBSCRIPTION_ID) return null
    val phone = getSystemService(TelephonyManager::class.java)?.createForSubscriptionId(id) ?: return null
    val carrier = phone.simOperator.orEmpty()
    return if (carrier.isEmpty()) null else SimCard(carrier, phone.simOperatorName.orEmpty().ifBlank { carrier })
}

/** No phone has room for more. */
private const val MOST = 4
