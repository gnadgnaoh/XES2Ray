package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import java.net.URI
import java.net.URISyntaxException

/** The web address in [text] if it is nothing else, so that it may be one of a subscription. */
fun webAddress(text: String): String? {
    val line = text.trim()
    if (line.any(Char::isWhitespace)) return null
    val address = try {
        URI(line)
    } catch (_: URISyntaxException) {
        return null
    }
    return line.takeIf { address.scheme?.lowercase() in setOf("http", "https") && !address.host.isNullOrEmpty() }
}

/** With what the [header]s of the provider's answer tell about it. */
fun Subscription.with(header: (name: String) -> String?): Subscription {
    val usage = header("Subscription-Userinfo").orEmpty().split(';').associate { it.substringBefore('=').trim().lowercase() to it.substringAfter('=').trim().toDoubleOrNull()?.toLong() }
    val title = header("Profile-Title")?.let(::titleOf)?.takeIf(String::isNotBlank)
    return copy(
        // The name that the user has given it stays.
        name = name.ifBlank { title ?: header("Content-Disposition")?.let(::fileIn) ?: URI(url).fragment ?: URI(url).host },
        used = listOfNotNull(usage["upload"], usage["download"]).ifEmpty { null }?.sum(),
        total = usage["total"]?.takeIf { it > 0 },
        ends = usage["expire"]?.takeIf { it > 0 }?.times(1000),
    )
}

/** Header values are ASCII, so other titles come in base64. */
private fun titleOf(value: String): String =
    if (value.startsWith("base64:")) decodeBase64(value.removePrefix("base64:")).orEmpty() else value

private fun fileIn(disposition: String): String? {
    val encoded = Regex("filename\\*=(?:UTF-8|utf-8)''([^;]+)").find(disposition)?.groupValues?.last()?.let(::decode)
    val name = encoded ?: Regex("filename=\"?([^\";]+)").find(disposition)?.groupValues?.last()
    return name?.substringBeforeLast('.')?.takeIf(String::isNotBlank)
}
