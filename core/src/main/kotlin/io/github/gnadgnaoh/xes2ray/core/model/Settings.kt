package io.github.gnadgnaoh.xes2ray.core.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonNames

/** How traffic gets from the apps into the core. */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
enum class Mode {
    /** Root: the kernel hands connections to the core unchanged. */
    @SerialName("tproxy") Tproxy,

    /** Root: the same, but TCP gets another destination on its way. */
    @SerialName("redirect") Redirect,

    /** Root: connections leave through a network device, and the core reads the packets there. Once there were two such modes. */
    @SerialName("tun") @JsonNames("tun2socks") Tun,

    /** Root: BPF programs lead connections to bpf2socks, which passes them on to the core. */
    @SerialName("bpf2socks") Bpf2socks,

    /** The app opens a VPN that ends in the core. This is the only one that works without root. */
    @SerialName("vpn") Vpn;

    val needsRoot get() = this != Vpn

    /** What to take if the kernel lacks something for this one. */
    val simpler: Mode?
        get() = when (this) {
            Bpf2socks -> Tproxy
            Tproxy -> Redirect
            Redirect -> Tun
            Tun, Vpn -> null
        }
}

/** Networks on which the proxy is active. */
@Serializable
enum class Networks {
    @SerialName("all") All,
    @SerialName("wifi") Wifi,
    @SerialName("mobile") Mobile,
}

@Serializable
enum class AppFilter {
    /** Everything except the listed apps uses the proxy. */
    @SerialName("exclude") Exclude,

    /** Only the listed apps use the proxy. */
    @SerialName("include") Include,
}

/** A choice the app can make by itself. */
@Serializable
enum class Auto {
    @SerialName("auto") Auto,
    @SerialName("on") On,
    @SerialName("off") Off;

    /** What it comes down to if the app would choose [choice]. */
    fun or(choice: Boolean): Boolean = if (this == Auto) choice else this == On
}

/** What apps get after the core failed several times in a row. */
@Serializable
enum class WhenDown {
    @SerialName("direct") Direct,
    @SerialName("block") Block,
}

/** What happens in the modes with root while another app has a VPN, too. */
@Serializable
enum class OtherVpn {
    /** Apps use the VPN, and the VPN uses the proxy. */
    @SerialName("through") Through,

    /** Apps use the VPN, which connects past the proxy. */
    @SerialName("yield") Yield,

    /** Apps use the proxy, and only those that do without it get into the VPN. */
    @SerialName("before") Before,
}

@Serializable
enum class LogLevel {
    @SerialName("none") None,
    @SerialName("error") Error,
    @SerialName("warning") Warning,
    @SerialName("info") Info,
    @SerialName("debug") Debug,
}

@Serializable
enum class Route {
    @SerialName("proxy") Proxy,
    @SerialName("direct") Direct,
    @SerialName("block") Block,
}

/** A routing rule written by the user. Every condition that is not empty has to match. */
@Serializable
data class Rule(
    val to: Route,
    val name: String = "",
    val enabled: Boolean = true,
    /** Names, each with everything below it, or Xray's `full:`, `keyword:` and `regexp:`. */
    val domains: List<String> = emptyList(),
    /** Addresses and ranges. */
    val ips: List<String> = emptyList(),
    val ports: String = "",
    /** `tcp`, `udp`, or empty for both. */
    val network: String = "",
)

@Serializable
data class Dns(
    /** Servers asked through the proxy, in Xray's notation. Empty picks one that fits the mode. */
    val remote: List<String> = emptyList(),
    /** Server for the proxy's own domain and for domains that go direct. Empty is the DNS of the network. */
    val direct: String = "",
    val hosts: Map<String, String> = emptyMap(),
)

/** What the user wants in one network: a mobile one by the [carrier] of the SIM card, or a [wifi] by its name. */
@Serializable
data class Special(
    /** The codes of the country and the carrier, like 45204. */
    val carrier: String = "",
    val wifi: String = "",
    /** What people call it. */
    val name: String = "",
    /** Id of the server that is used there. */
    val server: String = "",
    /** Whether nothing may get past this server, even if it does not work. */
    val only: Boolean = true,
) {
    fun isFor(other: Special) = carrier == other.carrier && wifi == other.wifi
}

@Serializable
data class Settings(
    val mode: Mode = Mode.Tproxy,
    /** Whether other servers take the place of the chosen one while it does not work. */
    val standIns: Boolean = false,
    val networks: Networks = Networks.All,
    /** Names of Wi-Fi networks that do without the proxy. */
    val directWifi: Set<String> = emptySet(),
    /** Networks with a server of their own. */
    val specials: List<Special> = emptyList(),
    val appFilter: AppFilter = AppFilter.Exclude,
    val apps: Set<String> = emptySet(),
    val hotspot: Boolean = false,
    /** Auto proxies IPv6 only when the server can reach IPv6 addresses. */
    val ipv6: Auto = Auto.Auto,
    /** Whether apps may use QUIC. Auto refuses it when the server is reached over TCP. */
    val quic: Auto = Auto.Auto,
    /** Google's push connection stays outside the proxy, so that idle timeouts do not wake the phone. */
    val pushDirect: Boolean = true,
    val dns: Dns = Dns(),
    val rules: List<Rule> = emptyList(),
    val whenDown: WhenDown = WhenDown.Direct,
    val otherVpn: OtherVpn = OtherVpn.Through,
    val autostart: Boolean = false,
    /** As long as this app is being tested it writes down everything. Later warnings will do. */
    val logLevel: LogLevel = LogLevel.Debug,
)
