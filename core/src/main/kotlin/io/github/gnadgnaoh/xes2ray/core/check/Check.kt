package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import kotlinx.serialization.Serializable

/** What came out of trying a server. */
@Serializable
data class Check(
    /** When that was, in milliseconds since 1970. */
    val at: Long,
    /** Milliseconds until an answer comes through a new connection. */
    val opening: Int? = null,
    /** The same through a connection that is already open. */
    val delay: Int? = null,
    /** Two letters for the country in which the server is on the internet. */
    val country: String? = null,
    /** Whether the server can reach IPv6 addresses. */
    val ipv6: Boolean? = null,
    val problem: Text? = null,
    /** The same in the words of the core. */
    val details: String? = null,
)
