package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.Base64

/** Says what is wrong with a value, or null when it is fine. */
typealias Check = (String) -> Text?

object Checks {
    private val hostName = Regex("[\\p{L}\\p{N}_]([\\p{L}\\p{N}_-]*[\\p{L}\\p{N}_])?(\\.[\\p{L}\\p{N}_]([\\p{L}\\p{N}_-]*[\\p{L}\\p{N}_])?)*\\.?")
    private val hex = Regex("[0-9a-fA-F]*")
    private val uuidForm = Regex("[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
    private val bandwidth = Regex("(\\d+(?:\\.\\d+)?)\\s*(b|bps|k|kb|kbps|m|mb|mbps|g|gb|gbps|t|tb|tbps)?", RegexOption.IGNORE_CASE)
    private val turnForm = Regex("(?:turn:(?://)?)?(\\[[^\\[\\]]+]|[^:/@?\\[\\]]+)(?::(\\d+))?(?:\\?transport=udp)?", RegexOption.IGNORE_CASE)
    private val dnsForm = Regex("(?:udp|tcp|https|h2c)://(\\[[^\\[\\]/]+]|[^:/@?#\\[\\]]+)(?::(\\d+))?(?:/\\S*)?")
    private val minecraftForm = Regex("(?!minecraft:|\\.\\.:)[a-z0-9_.-]+:[a-z0-9/._-]+")

    val host: Check = {
        if (isIp(it) || (it.length <= 253 && hostName.matches(it))) {
            null
        } else {
            Text("Must be a domain name or an IP address", "Phải là tên miền hoặc địa chỉ IP")
        }
    }

    val uuid: Check = { if (uuidForm.matches(it)) null else Text("Must be a UUID", "Phải là UUID") }

    /** Xray takes a UUID, or any text of up to 30 bytes that it turns into one. */
    val userId: Check = { if (it.encodeToByteArray().size in 1..30) null else uuid(it) }

    val playerName: Check = {
        if (it.length in 3..16 && it.all { c -> c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_' }) {
            null
        } else {
            Text("3 to 16 letters, digits or _", "Từ 3 đến 16 chữ cái, chữ số hoặc _")
        }
    }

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
        if (it == "origin" || it == "srcip" || isIpRange(it)) {
            null
        } else {
            Text("Must be an IP address, an IP range, origin or srcip", "Phải là địa chỉ IP, dải IP, origin hoặc srcip")
        }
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

    /** A name together with everything below it, or one of Xray's other notations. */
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

    val webAddress: Check = {
        val rest = it.removePrefix("https://").removePrefix("http://")
        if (rest != it && rest.isNotEmpty() && rest.none { c -> c in "@?# " }) {
            null
        } else {
            Text("Must be an http:// or https:// address", "Phải là địa chỉ http:// hoặc https://")
        }
    }

    /** Xray speaks with TURN servers over UDP only. */
    val turnServer: Check = {
        val place = turnForm.matchEntire(it)?.destructured
        if (place != null && host(place.component1().removeSurrounding("[", "]")) == null && ports(place.component2().ifEmpty { "3478" }) == null) {
            null
        } else {
            Text("Must be an address such as turn.example.com:3478", "Phải là địa chỉ dạng turn.example.com:3478")
        }
    }

    /** A name of the kind Minecraft gives to its own things. */
    val minecraftName: Check = {
        if (minecraftForm.matches(it) && it.length <= 128) {
            null
        } else {
            Text("Must be a name such as xmc:data, and not start with minecraft:", "Phải là tên dạng xmc:data và không bắt đầu bằng minecraft:")
        }
    }

    val address: Check = { if (isIp(it)) null else Text("Must be an IP address", "Phải là địa chỉ IP") }

    val addressRange: Check = {
        if (isIpRange(it)) null else Text("Must be an IP address or range", "Phải là địa chỉ hoặc dải IP")
    }

    /** base64url without padding, the only form Xray reads, from whatever form was pasted. */
    val base64Url: (String) -> String = { it.trim().trimEnd('=').replace('+', '-').replace('/', '_') }

    /** base64url text that decodes to one of [sizes] bytes. */
    fun key(vararg sizes: Int): Check = {
        if (decodedSize(it) in sizes) null else Text("Not a valid key, check that all of it was copied", "Khóa không đúng, hãy kiểm tra đã chép đủ chưa")
    }

    fun isIp(text: String) = isIpv4(text) || isIpv6(text)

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
