package io.github.gnadgnaoh.xes2ray.vpn

import io.github.gnadgnaoh.xes2ray.core.vpn.VpnWish
import java.io.Closeable

/**
 * What our VPN ends in. There is a VPN as long as somebody has this open, and we do so all the time: when
 * xes2rayd crashes, apps have to wait for the next one instead of going past the proxy.
 */
class Device<T : Closeable>(
    /** Opens a VPN. */
    private val establish: (VpnWish) -> T,
    /** Waits until Android has noticed that there is none any more. */
    private val awaitEnd: suspend () -> Unit,
) : Closeable {
    private var open: T? = null
    private var wish: VpnWish? = null

    /** Returns the one that fits [wish], if there should be a VPN at all. */
    suspend fun of(wish: VpnWish?): T? {
        if (wish == null) {
            close()
        } else if (open == null || wish != this.wish) {
            // Otherwise Android would take a new one for the last, and lead nobody there.
            if (open == null) awaitEnd()
            val new = establish(wish)
            close()
            open = new
            // Who wants another one has this one already.
            this.wish = wish.copy(another = false)
        }
        return open
    }

    override fun close() {
        open?.close()
        open = null
    }
}
