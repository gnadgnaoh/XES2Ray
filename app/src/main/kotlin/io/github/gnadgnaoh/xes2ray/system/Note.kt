package io.github.gnadgnaoh.xes2ray.system

import android.os.Process
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Writes down what the app does, for the [report][writeReport]. It is little compared to what xes2rayd has
 * to tell, so there are no levels.
 */
fun note(text: String, problem: Throwable? = null) {
    // Some phones throw away what is less important than this.
    if (problem == null) Log.i(TAG, text) else Log.w(TAG, text, problem)
    // Others keep nothing at all.
    val file = place ?: return
    val line = "${TIME.format(Instant.now())} ${Process.myPid()} $text\n${problem?.stackTraceToString().orEmpty()}".toByteArray()
    try {
        synchronized(lock) {
            if (file.length() > LIMIT) file.renameTo(file.old)
            FileOutputStream(file, true).use { out ->
                out.channel.lock().use { out.write(line) }
            }
        }
    } catch (_: IOException) {
        // The storage is full.
    }
}

/** From now on notes are also kept in [file]. If this process crashes, they tell why. */
fun keepNotes(file: File) {
    place = file
    val usual = Thread.getDefaultUncaughtExceptionHandler()
    Thread.setDefaultUncaughtExceptionHandler { thread, problem ->
        note("a crash in ${thread.name}", problem)
        usual?.uncaughtException(thread, problem)
    }
}

/** What has been kept, the oldest first. */
fun notes(): String = place?.run { listOf(old, this) }.orEmpty().filter(File::exists).joinToString("") { it.readText() }

@Volatile
private var place: File? = null

private val lock = Any()

private val File.old get() = File("$path.old")

private const val TAG = "XES2Ray"

/** In bytes. There are up to two files of this size. */
private const val LIMIT = 1L shl 20

/** Like in the log of xes2rayd. */
private val TIME = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss.SSSSSS").withZone(ZoneOffset.UTC)
