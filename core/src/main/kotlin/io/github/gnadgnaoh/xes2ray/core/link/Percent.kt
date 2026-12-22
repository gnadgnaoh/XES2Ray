package io.github.gnadgnaoh.xes2ray.core.link

import java.io.ByteArrayOutputStream

/** Percent-decodes UTF-8. A plus sign stays a plus sign, and a stray % is kept as it is. */
internal fun decode(text: String): String {
    if ('%' !in text) return text
    val out = ByteArrayOutputStream(text.length)
    var i = 0
    while (i < text.length) {
        val byte = if (text[i] == '%' && i + 2 < text.length) text.substring(i + 1, i + 3).toIntOrNull(16) else null
        if (byte != null) {
            out.write(byte)
            i += 3
        } else {
            val end = if (text[i].isHighSurrogate() && i + 1 < text.length) i + 2 else i + 1
            out.write(text.substring(i, end).encodeToByteArray())
            i = end
        }
    }
    return out.toByteArray().decodeToString()
}

/** Percent-encodes everything but the unreserved characters of RFC 3986. */
internal fun encode(text: String): String = buildString {
    for (byte in text.encodeToByteArray()) {
        val c = byte.toInt().toChar()
        if (c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "-._~") append(c) else append("%%%02X".format(byte))
    }
}
