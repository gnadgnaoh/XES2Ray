package io.github.gnadgnaoh.xes2ray.core.vpn

import kotlinx.serialization.Serializable

/** What xes2rayd wants to have a VPN for. */
@Serializable
data class VpnWish(
    /** Package names, and whether they are the only apps in the VPN or the only ones that are not. */
    val apps: List<String>,
    val onlyApps: Boolean,
    val ipv6: Boolean,
    /** Whether it has to be a new one, even if there is one like this. */
    val another: Boolean = false,
)

/** All addresses that start with the first [length] bits of [address]. */
data class Range(val address: String, val length: Int)

/**
 * How the network in the VPN looks. The addresses in it exist nowhere else, and the core answers whatever is
 * sent to the one of the DNS server.
 */
class Shape(ipv6: Boolean) {
    val addresses = listOf(Range("10.86.42.1", 30)) + if (ipv6) listOf(Range("fd86:4242::1", 126)) else emptyList()

    val dns = "10.86.42.2"

    /** Everything on the internet. What is nearby is left out, so that printers and the like stay within reach. */
    val routes = internet + Range(dns, 32) + if (ipv6) listOf(Range("2000::", 3)) else emptyList()

    companion object {
        /** Ranges that never lead to the internet, with multicast and broadcast. */
        private val NEARBY = listOf(
            block(0, 0, 8), block(10, 0, 8), block(100, 64, 10), block(127, 0, 8), block(169, 254, 16), block(172, 16, 12),
            block(192, 168, 16), block(224, 0, 3),
        )

        val NEARBY_RANGES = NEARBY.map { Range(it.toString(), it.length) }

        val internet = without(NEARBY, block(0, 0, 0)).map { Range(it.toString(), it.length) }

        private fun block(first: Int, second: Int, length: Int) = Block((first shl 24) or (second shl 16), length)

        /** The parts of [all] in which there is none of [holes]. */
        private fun without(holes: List<Block>, all: Block): List<Block> = when {
            holes.any { all in it } -> emptyList()
            holes.none { it in all } -> listOf(all)
            else -> all.halves().flatMap { without(holes, it) }
        }
    }

    private class Block(val start: Int, val length: Int) {
        operator fun contains(other: Block) = length <= other.length && (length == 0 || (start xor other.start) ushr (32 - length) == 0)

        fun halves() = listOf(Block(start, length + 1), Block(start or (1 shl (31 - length)), length + 1))

        override fun toString() = (24 downTo 0 step 8).joinToString(".") { (start ushr it and 0xff).toString() }
    }
}
