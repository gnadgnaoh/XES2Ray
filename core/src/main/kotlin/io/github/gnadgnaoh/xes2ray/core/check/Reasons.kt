package io.github.gnadgnaoh.xes2ray.core.check

import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.concurrent.ConcurrentHashMap

/** Why a connection has failed, in the [words] of the core. */
internal class Reason(
    val words: String,
    /** Whether the server was there and understood everything, but then had no answer. */
    val wasOpen: Boolean = false,
)

/** Finds out from what the core prints why connections through a server have failed. */
internal class Reasons {
    private val reasons = ConcurrentHashMap<String, Reason>()

    fun read(line: String) {
        val answer = NO_ANSWER.find(line)
        val (tag, words) = (answer ?: NO_CONNECTION.find(line) ?: return).destructured
        // A flow that waits for a connection ends with the same words as the connection.
        if (reasons[tag]?.words != words) reasons[tag] = Reason(words, wasOpen = answer != null)
    }

    /** Why the last connection through the outbound with [tag] failed. */
    fun of(tag: String): Reason? = reasons[tag]

    companion object {
        private val NO_CONNECTION = Regex("""] no connection to (\S+) after [\d.]+ s: (.+)""")

        /** When only the time is over, there is nothing to learn. */
        private val NO_ANSWER = Regex("""] \S+ through (\S+) ends after [\d.]+ s with \d+ bytes up, 0 down: (?!the app )(.+)""")
        private val STATUS = Regex("""answers with (\d{3})\b""")

        /** What [reason] means for someone who does not know the core. */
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
                has("does not speak TLS") -> Text(
                    "The server does not speak TLS. Check the port and the security.",
                    "Máy chủ không dùng TLS. Hãy kiểm tra cổng và mục bảo mật.",
                )
                has("does not know TLS 1.3") -> Text(
                    "This server only knows the old TLS 1.2, but these settings need TLS 1.3.",
                    "Máy chủ này chỉ có TLS 1.2 kiểu cũ, còn cấu hình này cần TLS 1.3.",
                )
                has("no DNS server", "was not found in time") -> Text(
                    "The DNS server of this network does not answer.", "Máy chủ DNS của mạng này không trả lời.",
                )
                has("has no address") -> Text("The domain of the server was not found.", "Không tìm thấy tên miền của máy chủ.")
                has("connection refused") -> Text(
                    "Nothing listens there. Check the address and the port.", "Máy chủ từ chối kết nối. Hãy kiểm tra địa chỉ và cổng.",
                )
                has("network is unreachable", "no route to host") -> Text("There is no way to the server.", "Không có đường tới máy chủ.")
                has("REALITY") -> Text(
                    "REALITY does not fit. Check the public key, the short ID and the SNI.",
                    "REALITY không khớp. Hãy kiểm tra khóa công khai, short ID và SNI.",
                )
                has("certificate") -> Text(
                    "The certificate does not fit. Check the SNI.", "Chứng chỉ của máy chủ không khớp. Hãy kiểm tra SNI.",
                )
                has(": alert ") -> Text("The server refuses TLS. Check the SNI.", "Máy chủ từ chối TLS. Hãy kiểm tra SNI.")
                has("timeout", "timed out", "does not answer", "stopped to answer") -> Text("The server does not answer.", "Máy chủ không trả lời.")
                else -> Text(
                    "The connection breaks. Check transport and security.",
                    "Kết nối bị ngắt. Hãy kiểm tra kiểu truyền tải và bảo mật.",
                )
            }
        }
    }
}
