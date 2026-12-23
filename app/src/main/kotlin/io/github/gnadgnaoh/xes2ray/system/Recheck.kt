package io.github.gnadgnaoh.xes2ray.system

import android.annotation.SuppressLint
import android.net.Network
import android.os.IBinder
import androidx.annotation.Keep

/**
 * A program of its own, which xes2rayd runs with the rights of root. If a network did not work, Android
 * takes longer and longer breaks before it looks again, but it does so at once when somebody claims that
 * the network works. Only since Android 14 there is a command for that.
 */
@Keep
// Android keeps apps from what it has for itself, but not programs like this one.
@SuppressLint("PrivateApi")
object Recheck {
    @JvmStatic
    fun main(arguments: Array<String>) {
        val service = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java).invoke(null, "connectivity")
        val connectivity = Class.forName("android.net.IConnectivityManager\$Stub").getMethod("asInterface", IBinder::class.java).invoke(null, service)
        val calls = Class.forName("android.net.IConnectivityManager")
        val claim = calls.getMethod("reportNetworkConnectivity", Network::class.java, Boolean::class.java)
        for (network in calls.getMethod("getAllNetworks").invoke(connectivity) as Array<*>) claim.invoke(connectivity, network, true)
    }
}
