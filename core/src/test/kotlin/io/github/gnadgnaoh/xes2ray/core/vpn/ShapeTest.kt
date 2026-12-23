package io.github.gnadgnaoh.xes2ray.core.vpn

import java.math.BigInteger
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Test

class ShapeTest {
    private fun number(address: String) = BigInteger(1, InetAddress.getByName(address).address)

    private operator fun Range.contains(address: String): Boolean {
        val bits = InetAddress.getByName(address).address.size * 8
        if (bits != InetAddress.getByName(this.address).address.size * 8) return false
        return number(address).shiftRight(bits - length) == number(this.address).shiftRight(bits - length)
    }

    @Test
    fun `everything on the internet goes into the vpn and nothing nearby does`() {
        val routes = Shape(ipv6 = true).routes
        for (address in listOf("1.1.1.1", "9.255.255.255", "11.0.0.0", "100.63.0.1", "100.128.0.1", "126.255.255.255", "128.0.0.0", "172.15.1.1", "172.32.0.0", "192.167.0.1", "192.169.0.1", "223.255.255.255", "10.86.42.2", "2606:4700::1111")) {
            assertEquals(address, 1, routes.count { address in it })
        }
        for (address in listOf("0.0.0.0", "10.0.0.1", "10.86.42.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "224.0.0.251", "255.255.255.255", "fe80::1", "fd00::1", "ff02::1")) {
            assertEquals(address, 0, routes.count { address in it })
        }
    }

    @Test
    fun `routes are as android wants them`() {
        val routes = Shape(ipv6 = true).routes
        for (route in routes) {
            val bits = InetAddress.getByName(route.address).address.size * 8
            val rest = BigInteger.ONE.shiftLeft(bits - route.length) - BigInteger.ONE
            assertEquals("$route", BigInteger.ZERO, number(route.address) and rest)
        }
        // Together with those that are left out they are everything there is.
        val sum = routes.filter { ':' !in it.address && it.length < 32 }.sumOf { 1L shl (32 - it.length) }
        assertEquals((1L shl 32) - (3L shl 24) - (1L shl 22) - (2L shl 16) - (1L shl 20) - (1L shl 29), sum)
        assertEquals(1, Shape(ipv6 = false).addresses.size)
        assertEquals(emptyList<Range>(), Shape(ipv6 = false).routes.filter { ':' in it.address })
    }
}
