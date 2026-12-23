package io.github.gnadgnaoh.xes2ray.vpn

import android.app.Application
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.system.network
import io.github.gnadgnaoh.xes2ray.system.provider
import io.github.gnadgnaoh.xes2ray.system.resolvers
import java.net.InetAddress
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter

/** What Android says about networks. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], application = Application::class)
class NetworksTest {
    private val phone = ApplicationProvider.getApplicationContext<Application>()
    private val manager = phone.getSystemService(ConnectivityManager::class.java)

    private fun properties(provider: String?, vararg dns: String) = LinkProperties().apply {
        interfaceName = "wlan0"
        setDnsServers(dns.map(InetAddress::getByName))
        ReflectionHelpers.callInstanceMethod<Unit>(this, "setPrivateDnsServerName", ClassParameter.from(String::class.java, provider))
    }

    private fun capabilities(transport: Int, valid: Boolean = false): NetworkCapabilities = ShadowNetworkCapabilities.newInstance().also {
        shadowOf(it).addTransportType(transport)
        if (valid) shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    @Test
    fun `the servers of the network are asked if android does not do that`() {
        val servers = arrayOf("192.168.1.1", "fe80::1", "fd00::53")
        val expected = listOf("192.168.1.1", "fd00:0:0:0:0:0:0:53")
        val strict = properties("dns.example.com", *servers)
        assertEquals(expected, phone.resolvers(strict))
        val automatic = properties(null, *servers)
        assertEquals(emptyList<String>(), phone.resolvers(automatic))
        // The network has only just come, but the user has chosen a provider long ago.
        Settings.Global.putString(phone.contentResolver, "private_dns_specifier", "dns.example.com")
        assertNull(phone.provider(automatic))
        Settings.Global.putString(phone.contentResolver, "private_dns_mode", "hostname")
        assertEquals("dns.example.com", phone.provider(automatic))
        assertEquals(expected, phone.resolvers(automatic))

        val network = DefaultNetwork(phone)
        assertNull(network.current.value)
        val wifi = ShadowNetwork.newInstance(100)
        network.onCapabilitiesChanged(wifi, capabilities(NetworkCapabilities.TRANSPORT_WIFI))
        network.onLinkPropertiesChanged(wifi, strict)
        val id = wifi.networkHandle ushr 32
        assertEquals(json("interface" to "wlan0", "kind" to "wifi", "id" to id, "dns" to expected), network.current.value)
        network.close()

        shadowOf(manager).setLinkProperties(manager.activeNetwork, strict)
        assertEquals(strict, phone.network)
    }

    @Test
    @OptIn(ExperimentalCoroutinesApi::class)
    fun `there is no new vpn before android has noticed the end of the last one`() = runTest {
        val own = OwnNetwork(phone)
        fun waits(): Boolean {
            val job = launch { own.awaitEnd() }
            runCurrent()
            return job.isActive.also { job.cancel() }
        }
        assertFalse(waits())

        own.expect()
        assertTrue(waits())
        val first = ShadowNetwork.newInstance(101)
        own.onAvailable(first)
        assertTrue(waits())
        val second = ShadowNetwork.newInstance(102)
        own.onAvailable(second)
        own.onLost(first)
        assertTrue(waits())
        own.onLost(second)
        assertFalse(waits())

        // Something has gone wrong, but that is no reason to wait forever.
        own.expect()
        own.awaitEnd()
        own.close()
    }

    @Test
    @OptIn(ExperimentalCoroutinesApi::class)
    fun `a provider that does not answer in the vpn is noticed`() = runTest {
        val own = OwnNetwork(phone)
        val heard = mutableListOf<String?>()
        val listener = launch { own.silent.collect { heard += it } }
        fun open(number: Int, provider: String?): Network = ShadowNetwork.newInstance(number).also {
            own.onAvailable(it)
            own.onCapabilitiesChanged(it, capabilities(NetworkCapabilities.TRANSPORT_VPN))
            own.onLinkPropertiesChanged(it, properties(provider))
        }
        fun answers(network: Network) = own.onCapabilitiesChanged(network, capabilities(NetworkCapabilities.TRANSPORT_VPN, valid = true))
        fun claimed(network: Network) = shadowOf(manager).reportedNetworkConnectivity[network]

        // Without private DNS there is nothing to wait for.
        val plain = open(101, null)
        advanceTimeBy(60_000)
        own.hurry()
        assertNull(claimed(plain))

        val quick = open(102, "dns.example.com")
        own.hurry()
        assertEquals(true, claimed(quick))
        advanceTimeBy(5_000)
        answers(quick)
        advanceTimeBy(60_000)
        assertEquals(setOf(null), heard.toSet())

        val slow = open(103, "dns.example.com")
        own.onLost(quick)
        advanceTimeBy(16_000)
        assertEquals("dns.example.com", heard.last())
        // News about the network do not have to wait for that when there is a new daemon.
        assertNull(own.silent.first())
        answers(slow)
        runCurrent()
        assertNull(heard.last())
        own.hurry()
        assertNull(claimed(slow))

        val last = open(104, "dns.example.com")
        own.onLost(last)
        advanceTimeBy(60_000)
        assertNull(heard.last())
        listener.cancel()
        own.close()
    }
}
