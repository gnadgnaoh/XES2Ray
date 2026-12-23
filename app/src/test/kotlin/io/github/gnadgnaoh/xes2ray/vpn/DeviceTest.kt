package io.github.gnadgnaoh.xes2ray.vpn

import io.github.gnadgnaoh.xes2ray.core.vpn.VpnWish
import java.io.Closeable
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

/** When there is a new VPN, and when the one from before stays. */
class DeviceTest {
    private val events = mutableListOf<String>()
    private var allowed = true

    private inner class End(private val name: String) : Closeable {
        override fun close() {
            events += "$name closes"
        }
    }

    private val device = Device({
        check(allowed) { "Android does not allow it" }
        val name = it.apps.single()
        events += "$name opens"
        End(name)
    }) { events += "nothing is left" }

    private fun wish(name: String) = VpnWish(listOf(name), onlyApps = false, ipv6 = true)

    private fun happened(vararg expected: String) {
        assertEquals(expected.toList(), events)
        events.clear()
    }

    @Test
    fun `a new daemon gets the vpn of the last one`() = runTest {
        val first = device.of(wish("a"))
        happened("nothing is left", "a opens")
        assertSame(first, device.of(wish("a")))
        happened()
        // The one that has it wants to start over.
        val second = device.of(wish("a").copy(another = true))
        happened("a opens", "a closes")
        assertSame(second, device.of(wish("a")))
        happened()
        device.of(wish("b"))
        happened("b opens", "a closes")
    }

    @Test
    fun `a vpn lasts until nobody wants it any more`() = runTest {
        val first = device.of(wish("a"))
        allowed = false
        assertThrows(IllegalStateException::class.java) { runTest { device.of(wish("b")) } }
        assertSame(first, device.of(wish("a")))
        happened("nothing is left", "a opens")
        assertNull(device.of(null))
        happened("a closes")
        assertNull(device.of(null))
        device.close()
        happened()

        allowed = true
        device.of(wish("a"))
        device.close()
        happened("nothing is left", "a opens", "a closes")
    }
}
