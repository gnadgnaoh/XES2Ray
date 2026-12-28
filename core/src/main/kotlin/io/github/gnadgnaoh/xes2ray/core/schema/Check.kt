package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.Base64

/** Says what is wrong with a value, or null when it is fine. */
typealias Check = (String) -> Text?

object Checks {
    private val hostName = Regex("[\\p{L}\\p{N}_]([\\p{L}\\p{N}_-]*[\\p{L}\\p{N}_])?(\\.[\\p{L}\\p{N}_]([\\p{L}\\p{N}_-]*[\\p{L}\\p{N}_])?)*\\.?")
    private val siteName = Regex("[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*\\.?")
    private val hex = Regex("[0-9a-fA-F]*")
    private val uuidForm = Regex("[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
    private val bandwidth = Regex("(\\d+(?:\\.\\d+)?)\\s*(b|bps|k|kb|kbps|m|mb|mbps|g|gb|gbps|t|tb|tbps)?", RegexOption.IGNORE_CASE)
    private val dnsForm = Regex("(?:udp|tcp|https|h2c)://(\\[[^\\[\\]/]+]|[^:/@?#\\[\\]]+)(?::(\\d+))?(?:/\\S*)?")

    val host: Check = {
        if (isIp(it) || (it.length <= 253 && hostName.matches(it))) {
            null
        } else {
            Text("Must be a domain name or an IP address", "Phải là tên miền hoặc địa chỉ IP")
        }
    }

    /** The name of a site, as TLS says it. */
    val domain: Check = {
        if (!isIp(it) && it.length <= 253 && siteName.matches(it)) null else Text("Must be a domain name", "Phải là tên miền")
    }

    val uuid: Check = { if (uuidForm.matches(it)) null else Text("Must be a UUID", "Phải là UUID") }

    /** A UUID, or any text of up to 30 bytes that it turns into one. */
    val userId: Check = { if (it.encodeToByteArray().size in 1..30) null else uuid(it) }

    val encryption: Check = { if (it == "none" || isVlessEncryption(it)) null else badEncryption }

    val shortId: Check = {
        if (hex.matches(it) && it.length % 2 == 0 && it.length <= 16) {
            null
        } else {
            Text("Must be an even number of hex digits, at most 16", "Phải là số chẵn chữ số hex, tối đa 16")
        }
    }

    val spiderX: Check = { if (it.startsWith("/")) null else Text("Must start with /", "Phải bắt đầu bằng /") }

    val certificatePins: Check = { pins ->
        val bad = pins.split(',').map { it.trim().replace(":", "") }.filter(String::isNotEmpty).any { it.length != 64 || !hex.matches(it) }
        if (bad) Text("Each SHA-256 has 64 hex digits", "Mỗi mã SHA-256 có 64 chữ số hex") else null
    }

    val sendThrough: Check = {
        if (isIpRange(it)) null else Text("Must be an IP address or range", "Phải là địa chỉ hoặc dải IP")
    }

    /** Hysteria style rate such as "100 mbps". Zero turns the limit off, anything else is at least 64 KiB/s. */
    val bandwidthLimit: Check = check@{
        val (number, unit) = bandwidth.matchEntire(it.trim())?.destructured
            ?: return@check Text("Write a number with a unit, such as 100 mbps", "Ghi số kèm đơn vị, ví dụ 100 mbps")
        val scale = when (unit.lowercase().firstOrNull()) {
            'k' -> 1L shl 10
            'm' -> 1L shl 20
            'g' -> 1L shl 30
            't' -> 1L shl 40
            else -> 1L
        }
        val bytes = number.toDouble() * scale / 8
        if (bytes == 0.0 || bytes >= 65536) null else Text("Must be 0 or at least 0.5 mbps", "Phải là 0 hoặc từ 0.5 mbps trở lên")
    }

    val ports: Check = { list ->
        val good = list.split(',').all { part ->
            val ends = part.trim().split('-').map { it.toIntOrNull() ?: 0 }
            ends.size in 1..2 && ends.all { it in 1..65535 } && ends.first() <= ends.last()
        }
        if (good) null else Text("Write ports such as 443,20000-30000", "Ghi cổng dạng 443,20000-30000")
    }

    /** A name together with everything below it, or one of the other notations that Xray has made known. */
    val domainRule: Check = check@{
        val rest = it.substringAfter(':')
        val good = when (it.substringBefore(':', "")) {
            "" -> hostName.matches(it.removePrefix("*."))
            "domain", "full" -> hostName.matches(rest)
            "keyword" -> rest.isNotEmpty()
            "regexp" -> rest.isNotEmpty() && runCatching { Regex(rest) }.isSuccess
            "geosite" -> return@check noGeoFiles
            else -> false
        }
        if (good) null else Text("$it is not a domain, nor domain:, full:, keyword: or regexp:", "$it không phải tên miền, cũng không phải domain:, full:, keyword: hay regexp:")
    }

    val addressRule: Check = {
        when {
            it.startsWith("geoip:") -> noGeoFiles
            isIpRange(it) -> null
            else -> Text("$it is not an IP address or range", "$it không phải địa chỉ hay dải IP")
        }
    }

    val dnsServer: Check = {
        val url = dnsForm.matchEntire(it)?.groupValues
        if (isIp(it) || (url != null && host(url[1].removeSurrounding("[", "]")) == null && ports(url[2].ifEmpty { "53" }) == null)) {
            null
        } else {
            Text("Must be like 1.1.1.1, tcp://1.1.1.1 or https://1.1.1.1/dns-query", "Phải có dạng 1.1.1.1, tcp://1.1.1.1 hoặc https://1.1.1.1/dns-query")
        }
    }

    val address: Check = { if (isIp(it)) null else Text("Must be an IP address", "Phải là địa chỉ IP") }

    val addressRange: Check = {
        if (isIpRange(it)) null else Text("Must be an IP address or range", "Phải là địa chỉ hoặc dải IP")
    }

    /** base64url without padding, the only form that the core reads, from whatever form was pasted. */
    val base64Url: (String) -> String = { it.trim().trimEnd('=').replace('+', '-').replace('/', '_') }

    /** base64url text that decodes to one of [sizes] bytes. */
    fun key(vararg sizes: Int): Check = {
        if (decodedSize(it) in sizes) null else Text("Not a valid key, check that all of it was copied", "Khóa không đúng, hãy kiểm tra đã chép đủ chưa")
    }

    fun isIp(text: String) = isIpv4(text) || isIpv6(text)

    /** Whether [text] is an address in a private network, or a name that is only known in one. */
    fun isNearby(text: String): Boolean {
        if (isIpv6(text)) return nearbyIpv6.containsMatchIn(text)
        if (!isIpv4(text)) return nearbyName.containsMatchIn(text)
        val (first, second) = text.split('.').map { it.toInt() }
        return when (first) {
            10 -> true
            100 -> second in 64..127
            169 -> second == 254
            172 -> second in 16..31
            192 -> second == 168
            else -> false
        }
    }

    private val nearbyIpv6 = Regex("^f(e[89ab]|[cd][0-9a-f])[0-9a-f]:", RegexOption.IGNORE_CASE)
    private val nearbyName = Regex("""\.(local|lan|home\.arpa)\.?$""", RegexOption.IGNORE_CASE)

    /** An address, or a range such as 10.0.0.0/8. */
    fun isIpRange(text: String): Boolean {
        val address = text.substringBefore('/')
        val prefix = text.substringAfter('/', "0").toIntOrNull() ?: return false
        return prefix >= 0 && ((isIpv4(address) && prefix <= 32) || (isIpv6(address) && prefix <= 128))
    }

    fun isIpv4(text: String): Boolean {
        val parts = text.split('.')
        return parts.size == 4 && parts.all { part -> part.length in 1..3 && part.all { it in '0'..'9' } && part.toInt() <= 255 }
    }

    fun isIpv6(text: String): Boolean {
        if (':' !in text || text.any { it !in "0123456789abcdefABCDEF:." }) return false
        val halves = text.split("::")
        if (halves.size > 2) return false
        var groups = 0
        for (half in halves) {
            if (half.isEmpty()) continue
            val parts = half.split(':')
            for ((i, part) in parts.withIndex()) {
                groups += when {
                    '.' in part && i == parts.lastIndex && half === halves.last() && isIpv4(part) -> 2
                    part.length in 1..4 && '.' !in part -> 1
                    else -> return false
                }
            }
        }
        return if (halves.size == 2) groups < 8 else groups == 8
    }

    /** `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.padding…].<key>`, as printed by `xray vlessenc`. */
    private fun isVlessEncryption(text: String): Boolean {
        val parts = text.split('.')
        return parts.size >= 4 && parts[0] == "mlkem768x25519plus" &&
            parts[1] in setOf("native", "xorpub", "random") && parts[2] in setOf("1rtt", "0rtt") &&
            parts.drop(3).filter { it.length >= 20 }.let { keys -> keys.isNotEmpty() && keys.all { decodedSize(it) in setOf(32, 1184) } }
    }

    private val noGeoFiles = Text("The app has no geosite and geoip files yet", "App chưa có bộ dữ liệu geosite và geoip")

    private val badEncryption = Text(
        "Must be none, or the encryption string printed by xray vlessenc",
        "Phải là none, hoặc chuỗi encryption do lệnh xray vlessenc in ra",
    )

    private fun decodedSize(text: String): Int = try {
        Base64.getUrlDecoder().decode(text).size
    } catch (e: IllegalArgumentException) {
        -1
    }
}
