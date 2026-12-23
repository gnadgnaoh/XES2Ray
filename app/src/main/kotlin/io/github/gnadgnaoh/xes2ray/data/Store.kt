package io.github.gnadgnaoh.xes2ray.data

import android.util.Log
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.model.Library
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException

/** Where the [Library] is, in the directory with the [files] of the app. */
private fun home(files: File) = File(files, "library.json")

/** What is stored right now. */
fun readLibrary(files: File): Library {
    val file = home(files)
    return try {
        AppJson.decodeFromString(file.readText())
    } catch (_: FileNotFoundException) {
        Library()
    } catch (e: SerializationException) {
        // Nobody knows how that can happen, but the servers may still be in there.
        Log.e("XES2Ray", "cannot read ${file.name}", e)
        file.copyTo(File(file.path + ".broken"), overwrite = true)
        Library()
    }
}

/** Keeps the [Library] in a file. There must only be one of these for each of them. */
class Store(files: File, scope: CoroutineScope, private val disk: CoroutineDispatcher = Dispatchers.IO) {
    private val file = home(files)
    private val current = MutableStateFlow<Library?>(null)

    /** Null until the file has been read. */
    val library: StateFlow<Library?> = current.asStateFlow()

    init {
        scope.launch {
            val stored = withContext(disk) { readLibrary(files) }
            current.value = stored
            // If changes come faster than they can be written, only the last one is.
            library.filterNotNull().drop(1).collect { withContext(disk) { write(it) } }
        }
    }

    suspend fun loaded(): Library = library.filterNotNull().first()

    /** Only after it has been [loaded]. */
    fun change(change: (Library) -> Library) = current.update { change(checkNotNull(it) { "nothing is loaded yet" }) }

    private fun write(library: Library) {
        try {
            val next = File(file.path + ".new")
            FileOutputStream(next).use {
                it.write(AppJson.encodeToString(library).encodeToByteArray())
                it.fd.sync()
            }
            if (!next.renameTo(file)) throw IOException("cannot rename it")
        } catch (e: IOException) {
            // The disk is full. The next change tries again.
            Log.e("XES2Ray", "cannot write ${file.name}", e)
        }
    }
}
