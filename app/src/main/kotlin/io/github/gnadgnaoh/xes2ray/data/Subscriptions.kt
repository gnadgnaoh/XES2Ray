package io.github.gnadgnaoh.xes2ray.data

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.link.Found
import io.github.gnadgnaoh.xes2ray.core.link.readServers
import io.github.gnadgnaoh.xes2ray.core.link.with
import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import io.github.gnadgnaoh.xes2ray.core.model.newId
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Gets servers from the web. [agent] is what the providers get to know about this app. */
class Subscriptions(private val store: Store, private val scope: CoroutineScope, private val agent: String, private val tell: (News) -> Unit) {
    private val current = MutableStateFlow(emptySet<String>())

    /** Ids of the subscriptions that are being read. */
    val running: StateFlow<Set<String>> = current.asStateFlow()

    /** Adds the one at [url] if its servers can be read. */
    fun add(url: String) {
        val known = store.library.value?.subscriptions?.find { it.url == url }
        update(known ?: Subscription(newId(), "", url))
    }

    /** Unless it is [quiet], the user hears about it. */
    fun update(subscription: Subscription, quiet: Boolean = false) {
        if (subscription.id in current.value) return
        current.update { it + subscription.id }
        scope.launch {
            try {
                val (told, found) = withContext(Dispatchers.IO) { download(subscription) }
                if (found.servers.isEmpty()) {
                    // The servers that are there may still work.
                    if (!quiet) tell(News(Text("No servers there", "Ở đó không có máy chủ nào"), found.failures))
                    return@launch
                }
                store.change { it.plus(told, found.servers) }
                val count = found.servers.size
                if (!quiet) tell(News(Text("${told.name}: $count servers", "${told.name}: $count máy chủ")))
            } catch (e: IOException) {
                if (!quiet) tell(News(Text("Cannot read the subscription", "Không tải được gói đăng ký"), listOf(Text(e.toString(), e.toString()))))
            } finally {
                current.update { it - subscription.id }
            }
        }
    }

    /** Reads all that have not been read for a day. */
    fun refresh() {
        scope.launch {
            val now = System.currentTimeMillis()
            store.loaded().subscriptions.filter { now - it.updated !in 0..DAY }.forEach { update(it, quiet = true) }
        }
    }

    private fun download(subscription: Subscription): Pair<Subscription, Found> {
        var url = URL(subscription.url.substringBefore('#'))
        repeat(REDIRECTS) {
            val connection = url.openConnection() as? HttpURLConnection ?: throw IOException("not a web address: $url")
            try {
                connection.connectTimeout = LIMIT
                connection.readTimeout = LIMIT
                // It does not follow those between http and https.
                connection.instanceFollowRedirects = false
                connection.setRequestProperty("User-Agent", agent)
                val code = connection.responseCode
                if (code in 300..399) {
                    url = URL(url, connection.getHeaderField("Location") ?: throw IOException("HTTP $code"))
                    return@repeat
                }
                if (code != 200) throw IOException("HTTP $code")
                val text = connection.inputStream.use(::read)
                return subscription.with(connection::getHeaderField).copy(updated = System.currentTimeMillis()) to readServers(text)
            } finally {
                connection.disconnect()
            }
        }
        throw IOException("too many redirects")
    }

    private fun read(input: InputStream): String {
        val text = ByteArrayOutputStream()
        val part = ByteArray(16 * 1024)
        while (true) {
            val count = input.read(part)
            if (count < 0) return text.toByteArray().decodeToString()
            text.write(part, 0, count)
            if (text.size() > LARGEST) throw IOException("this is too much for a subscription")
        }
    }

    private companion object {
        const val DAY = 86_400_000L
        const val LIMIT = 15_000
        const val REDIRECTS = 6
        const val LARGEST = 8 shl 20
    }
}
