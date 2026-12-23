package io.github.gnadgnaoh.xes2ray.system

import android.app.ActivityManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.PowerManager
import io.github.gnadgnaoh.xes2ray.App
import io.github.gnadgnaoh.xes2ray.BuildConfig
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.proxy.ProxyState
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Puts everything into one file that somebody needs to find out why something does not work. Most of it
 * comes from xes2rayd, which can tell more as root. This takes some seconds. Nobody can use the server
 * with what is in there.
 */
fun App.writeReport(library: Library, state: ProxyState): File {
    val directory = File(cacheDir, "reports")
    // The last one has been sent.
    directory.deleteRecursively()
    directory.mkdirs()
    val now = ZonedDateTime.now()
    val file = File(directory, "XES2Ray-${now.format(DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmm"))}.txt")
    file.outputStream().use { output ->
        output.write((listOf("XES2Ray ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) at $now") + about(library, state)).joinToString("\n").encodeToByteArray())
        // Without root this works, too, but there is less to find out.
        if (!library.rooted || !ask(true, output)) ask(false, output)
    }
    return file
}

/**
 * Returns whether there was an answer. Up to version 12 Android writes down which links it opens, and in
 * that of a server there is who may use it.
 */
private fun App.ask(root: Boolean, output: OutputStream): Boolean = try {
    var lines = 0
    report(root).use { partner ->
        // This takes every byte as it is.
        partner.input.bufferedReader(Charsets.ISO_8859_1).forEachLine { line ->
            output.write("${line.replace(LINK, "$1hidden@")}\n".toByteArray(Charsets.ISO_8859_1))
            lines++
        }
    }
    lines > 0
} catch (e: IOException) {
    output.write("\n===== xes2rayd, as root: $root\n$e\n".encodeToByteArray())
    false
}

private fun App.about(library: Library, state: ProxyState): List<String> {
    val activities = getSystemService(ActivityManager::class.java)
    val power = getSystemService(PowerManager::class.java)
    val networks = getSystemService(ConnectivityManager::class.java)
    return buildList {
        add("${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE}), Android ${Build.VERSION.RELEASE} (${Build.VERSION.SDK_INT}), ${Build.VERSION.SECURITY_PATCH}, ${Build.SUPPORTED_ABIS.joinToString()}")
        add("$state")
        add("rooted: ${library.rooted}, on: ${library.on}, ${library.settings}")
        add("${library.servers.size} servers, the config is ${planOf(library)?.config?.withoutSecrets()}")
        add("saves power: ${power.isPowerSaveMode}, may drain the battery: ${power.isIgnoringBatteryOptimizations(packageName)}")
        if (Build.VERSION.SDK_INT >= 28) add("restricted in the background: ${activities.isBackgroundRestricted}")
        add("The network is ${networks.activeNetwork}. All of them:")
        @Suppress("DEPRECATION")
        for (network in networks.allNetworks) add("$network ${networks.getNetworkCapabilities(network)} ${networks.getLinkProperties(network)}")
        if (Build.VERSION.SDK_INT >= 30) {
            add("Why the app has ended:")
            for (end in activities.getHistoricalProcessExitReasons(null, 0, 30)) add("$end")
        }
        add("What the app has done:")
        add(notes())
    }
}

private val LINK = Regex("""(vless://)[^@\s]+@""")

/** What lets somebody use a server. */
private val SECRETS = setOf("id", "password", "encryption", "publicKey", "shortId")

private fun JsonElement.withoutSecrets(): JsonElement = when (this) {
    is JsonObject -> JsonObject(mapValues { (name, value) -> if (name in SECRETS) JsonPrimitive("hidden") else value.withoutSecrets() })
    is JsonArray -> JsonArray(map { it.withoutSecrets() })
    else -> this
}
