package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.concurrent.ConcurrentHashMap

/** Finds out from what Xray prints why connections through a server have failed. */
internal class Reasons {
    /** Tags of the outbounds, by the numbers of the connections that they got. */
    private val outbounds = ConcurrentHashMap<String, String>()
    private val reasons = ConcurrentHashMap<String, String>()

    /** What the last DNS server that was asked for the address of a server had to say. */
    private val lookups = ConcurrentHashMap<String, String>()

    fun read(line: String) {
        val (connection, message) = LINE.find(line)?.destructured ?: return
        TAKEN.find(message)?.let { outbounds[connection] = it.groupValues[1] }
        val outbound = outbounds[connection] ?: return
        when {
            // The next one may know it. On many networks nobody asks for IPv6, which leaves the answer empty.
            LOOKUP in message -> if (EMPTY in message) lookups.putIfAbsent(outbound, message) else lookups[outbound] = message
            NO_ADDRESS in message -> lookups.remove(outbound)?.let { reasons[outbound] = shorten(it) }
            FAILURE in message -> reasons[outbound] = shorten(message)
        }
    }

    /** Why the last connection through the outbound with [tag] failed, in Xray's words. */
    fun of(tag: String): String? = reasons[tag]

    /** Errors are nested, and the last ones say what happened. After several attempts they are in brackets. */
    private fun shorten(message: String): String {
        val causes = message.substringAfter("common/retry: [").substringBefore("] > common/retry:").split(" > ")
        return causes.takeLast(2).joinToString(": ") { it.replace(MODULE, "").replace(ADDRESS, "") }
    }

    companion object {
        private val LINE = Regex("""\[\w+] \[(\d+)] (.+)""")
        private val TAKEN = Regex("""taking detour \[([^]]+)]""")
        private val FAILURE = Regex("failed to|unexpected status|broken|closed by|reset by")
        private val LOOKUP = Regex("failed to lookup ip for")
        private val EMPTY = Regex("> app/dns/types: empty response")
        private val NO_ADDRESS = Regex("failed to resolve ip for|[>:] rcode: |$EMPTY")
        private val MODULE = Regex("^[a-z0-9_]+(/[a-z0-9_]+)+: ")

        /** With XHTTP these contain a lot of padding. */
        private val ADDRESS = Regex("""(?:\w+ )?["(]?\w+://[^\s")]+[")]?:? ?""")
        private val STATUS = Regex("""(?:status\D{0,40}|failed to dial )(\d{3})\b""")

        private operator fun String.contains(pattern: Regex) = pattern.containsMatchIn(this)

        /** What [details] mean for someone who does not know Xray. */
        fun explain(details: String?): Text {
            if (details == null) {
                return Text(
                    "The server closes the connection. The user ID is probably wrong.",
                    "Máy chủ đóng kết nối. Có thể UUID không đúng.",
                )
            }
            val status = STATUS.find(details)?.groupValues?.last()
            fun has(vararg words: String) = words.any { it in details }
            return when {
                status != null -> Text(
                    "The server answers with error $status. Check the path and the host.",
                    "Máy chủ báo lỗi $status. Hãy kiểm tra đường dẫn (path) và host.",
                )
                has("failed to lookup ip") && has("deadline exceeded", "timeout") -> Text(
                    "The DNS server of this network does not answer.", "Máy chủ DNS của mạng này không trả lời.",
                )
                has("failed to lookup ip", "no such host", "server misbehaving", "empty response", "IP list") -> Text(
                    "The domain of the server was not found.", "Không tìm thấy tên miền của máy chủ.",
                )
                has("connection refused") -> Text(
                    "Nothing listens there. Check the address and the port.", "Máy chủ từ chối kết nối. Hãy kiểm tra địa chỉ và cổng.",
                )
                has("network is unreachable", "no route to host") -> Text("There is no way to the server.", "Không có đường tới máy chủ.")
                has("REALITY") -> Text(
                    "REALITY does not fit. Check the public key, the short ID and the SNI.",
                    "REALITY không khớp. Hãy kiểm tra khóa công khai, short ID và SNI.",
                )
                has("x509", "certificate") -> Text(
                    "The certificate does not fit. Check the SNI.", "Chứng chỉ của máy chủ không khớp. Hãy kiểm tra SNI.",
                )
                has("timeout", "timed out", "deadline exceeded", "no recent network activity") -> Text("The server does not answer.", "Máy chủ không trả lời.")
                else -> Text(
                    "The connection breaks. Check transport and security.",
                    "Kết nối bị ngắt. Hãy kiểm tra kiểu truyền tải và bảo mật.",
                )
            }
        }
    }
}
