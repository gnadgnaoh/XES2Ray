package io.github.gnadgnaoh.xes2ray.data

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** The newest version of this app on GitHub, or null if there is none. GitHub gets to know [agent]. */
suspend fun newestVersion(agent: String, address: String = LATEST): String? = withContext(Dispatchers.IO) {
    val connection = URL(address).openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = LIMIT
        connection.readTimeout = LIMIT
        connection.setRequestProperty("User-Agent", agent)
        when (val code = connection.responseCode) {
            200 -> {
                val release = Json.parseToJsonElement(connection.inputStream.bufferedReader().readText())
                release.jsonObject["tag_name"]?.jsonPrimitive?.content?.removePrefix("v")
            }
            404 -> null
            else -> throw IOException("HTTP $code")
        }
    } finally {
        connection.disconnect()
    }
}

/** Whether the version [this] came out after [other]. */
fun String.isNewerThan(other: String): Boolean {
    fun parts(version: String) = version.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
    val (mine, theirs) = parts(this) to parts(other)
    for (at in 0 until maxOf(mine.size, theirs.size)) {
        val difference = mine.getOrElse(at) { 0 }.compareTo(theirs.getOrElse(at) { 0 })
        if (difference != 0) return difference > 0
    }
    return false
}

private const val LATEST = "https://api.github.com/repos/gnadgnaoh/XES2Ray/releases/latest"

/** In milliseconds. */
private const val LIMIT = 15_000
