package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.concurrent.ConcurrentHashMap

/** Why a connection has failed, in the [words] of a core. */
internal class Reason(
    val words: String,
    /** Whether the server was there and understood everything, but then had no answer. */
    val wasOpen: Boolean = false,
)

/** Finds out from what a core prints why connections through a server have failed. */
internal class Reasons {
    /** Tags of the outbounds, by the numbers of the connections that they got from Xray. */
    private val outbounds = ConcurrentHashMap<String, String>()
    private val reasons = ConcurrentHashMap<String, Reason>()

    /** What the last DNS server that was asked for the address of a server had to say. */
    private val lookups = ConcurrentHashMap<String, String>()

    fun read(line: String) {
        NO_CONNECTION.find(line)?.let { return keep(it, false) }
        NO_ANSWER.find(line)?.let { return keep(it, true) }
        val (connection, message) = LINE.find(line)?.destructured ?: return
        TAKEN.find(message)?.let { outbounds[connection] = it.groupValues[1] }
        val outbound = outbounds[connection] ?: return
        when {
            // The next one may know it. On many networks nobody asks for IPv6, which leaves the answer empty.
            LOOKUP in message -> if (EMPTY in message) lookups.putIfAbsent(outbound, message) else lookups[outbound] = message
            NO_ADDRESS in message -> lookups.remove(outbound)?.let { reasons[outbound] = Reason(shorten(it)) }
            FAILURE in message -> reasons[outbound] = Reason(shorten(message))
        }
    }

    /** Why the last connection through the outbound with [tag] failed. */
    fun of(tag: String): Reason? = reasons[tag]

    /** Our own core says all of it in one line. */
    private fun keep(found: MatchResult, wasOpen: Boolean) {
        val (tag, words) = found.destructured
        // A flow that waits for a connection ends with the same words as the connection.
        if (reasons[tag]?.words != words) reasons[tag] = Reason(words, wasOpen)
    }

    /** Errors are nested, and the last ones say what happened. After several attempts they are in brackets. */
    private fun shorten(message: String): String {
        val causes = message.substringAfter("common/retry: [").substringBefore("] > common/retry:").split(" > ")
        return causes.takeLast(2).joinToString(": ") { it.replace(MODULE, "").replace(ADDRESS, "") }
    }

    companion object {
        /** From our own core. When only the time is over, there is nothing to learn. */
        private val NO_CONNECTION = Regex("""] no connection to (\S+) after [\d.]+ s: (.+)""")
        private val NO_ANSWER = Regex("""] \S+ through (\S+) ends after [\d.]+ s with \d+ bytes up, 0 down: (?!the app )(.+)""")

        /** From Xray. */
        private val LINE = Regex("""\[\w+] \[(\d+)] (.+)""")
        private val TAKEN = Regex("""taking detour \[([^]]+)]""")
        private val FAILURE = Regex("failed to|unexpected status|broken|closed by|reset by")
        private val LOOKUP = Regex("failed to lookup ip for")
        private val EMPTY = Regex("> app/dns/types: empty response")
        private val NO_ADDRESS = Regex("failed to resolve ip for|[>:] rcode: |$EMPTY")
        private val MODULE = Regex("^[a-z0-9_]+(/[a-z0-9_]+)+: ")

        /** With XHTTP these contain a lot of padding. */
        private val ADDRESS = Regex("""(?:\w+ )?["(]?\w+://[^\s")]+[")]?:? ?""")
        private val STATUS = Regex("""(?:status\D{0,40}|failed to dial |answers with )(\d{3})\b""")

        private operator fun String.contains(pattern: Regex) = pattern.containsMatchIn(this)

        /** What [reason] means for someone who does not know the cores. */
        fun explain(reason: Reason?): Text {
            val words = reason?.words.orEmpty()
            val status = STATUS.find(words)?.groupValues?.last()
            fun has(vararg parts: String) = parts.any { words.contains(it, ignoreCase = true) }
            return when {
                status != null -> Text(
                    "The server answers with error $status. Check the path and the host.",
                    "Máy chủ báo lỗi $status. Hãy kiểm tra đường dẫn (path) và host.",
                )
                has("of gRPC") -> Text(
                    "The server does not know this gRPC service. Check the service name.",
                    "Máy chủ không có dịch vụ gRPC này. Hãy kiểm tra tên dịch vụ (serviceName).",
                )
                reason == null || reason.wasOpen && has("closed", "has ended", "said everything", "connection reset") -> Text(
                    "The server closes the connection. The user ID is probably wrong.",
                    "Máy chủ đóng kết nối. Có thể UUID không đúng.",
                )
                has("does not speak TLS", "does not look like a TLS") -> Text(
                    "The server does not speak TLS. Check the port and the security.",
                    "Máy chủ không dùng TLS. Hãy kiểm tra cổng và mục bảo mật.",
                )
                has("TLS 1.3, so it needs Xray") -> Text(
                    "This server only knows the old TLS 1.2. Choose Xray as the core in the settings.",
                    "Máy chủ này chỉ có TLS 1.2 kiểu cũ. Hãy chọn lõi Xray trong Cài đặt.",
                )
                has("failed to lookup ip") && has("deadline exceeded", "timeout") || has("no DNS server", "was not found in time") -> Text(
                    "The DNS server of this network does not answer.", "Máy chủ DNS của mạng này không trả lời.",
                )
                has("failed to lookup ip", "no such host", "server misbehaving", "empty response", "IP list", "has no address") -> Text(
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
                has(": alert ") -> Text("The server refuses TLS. Check the SNI.", "Máy chủ từ chối TLS. Hãy kiểm tra SNI.")
                has("timeout", "timed out", "deadline exceeded", "no recent network activity", "does not answer", "stopped to answer") ->
                    Text("The server does not answer.", "Máy chủ không trả lời.")
                else -> Text(
                    "The connection breaks. Check transport and security.",
                    "Kết nối bị ngắt. Hãy kiểm tra kiểu truyền tải và bảo mật.",
                )
            }
        }
    }
}
