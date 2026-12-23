package io.github.gnadgnaoh.xes2ray.core.model

import io.github.gnadgnaoh.xes2ray.core.AppJson
import kotlinx.serialization.Serializable

/** What a file with everything the user has set up looks like. [xes2ray] tells how to read it. */
@Serializable
private class Backup(val xes2ray: Int, val library: Library)

/** For another phone, or for this one after the app was removed. Whoever has it can use the servers. */
fun Library.toBackup(): String = AppJson.encodeToString(Backup(1, copy(checks = emptyMap(), on = false, rooted = false)))

/** With what is in [text] instead of what the user has set up here, or null if that is no backup. */
fun Library.withBackup(text: String): Library? = try {
    AppJson.decodeFromString<Backup>(text).library.copy(on = on, rooted = rooted)
} catch (_: IllegalArgumentException) {
    null
}
