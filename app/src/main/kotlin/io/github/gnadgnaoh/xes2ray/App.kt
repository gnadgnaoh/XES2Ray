package io.github.gnadgnaoh.xes2ray

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.proxy.ChildProgram
import io.github.gnadgnaoh.xes2ray.proxy.Listener
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.system.EarlyReceiver
import io.github.gnadgnaoh.xes2ray.system.ToggleTile
import io.github.gnadgnaoh.xes2ray.system.isShutOut
import io.github.gnadgnaoh.xes2ray.system.keepNotes
import io.github.gnadgnaoh.xes2ray.system.network
import io.github.gnadgnaoh.xes2ray.system.note
import io.github.gnadgnaoh.xes2ray.system.planOf
import io.github.gnadgnaoh.xes2ray.system.resolvers
import io.github.gnadgnaoh.xes2ray.vpn.ProxyVpn
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

open class App : Application() {
    /** Everything behind the screens. The process of the VPN does without it. */
    val model by lazy {
        Model(filesDir, cacheDir, CoreProgram(File(programs.orEmpty(), "libxes2ray-core.so")), MainScope(), { network?.let(::resolvers).orEmpty() }, ::isShutOut, ::planOf, ::vpn, ::daemon)
    }

    // Android only unpacks programs that look like libraries.
    private val programs get() = applicationInfo.nativeLibraryDir

    override fun onCreate() {
        super.onCreate()
        if (process.endsWith(":boot")) return
        keepNotes(File(noBackupFilesDir, "notes.txt"))
        note("${BuildConfig.VERSION_NAME} starts${if (process.endsWith(":vpn")) " for the VPN" else ""}")
        if (process.endsWith(":vpn")) return
        model.scope.launch { model.store.library.filterNotNull().map { it.settings }.distinctUntilChanged().collect { note("$it") } }
        model.scope.launch {
            model.store.library.filterNotNull().map { it.on to it.server?.name }.distinctUntilChanged().collect { ToggleTile.update(this@App) }
        }
        model.scope.launch {
            val starts = model.store.library.filterNotNull().map { it.on && it.rooted && it.settings.autostart && it.settings.mode.needsRoot }
            starts.distinctUntilChanged().flowOn(Dispatchers.IO).collect { EarlyReceiver.set(this@App, it) }
        }
    }

    /** What this process is called. [ProxyVpn] and [EarlyReceiver] have others than the screens. */
    private val process by lazy { File("/proc/self/cmdline").readText().substringBefore('\u0000') }

    open fun daemon(argument: String): Partner = ChildProgram(listOf("su", "-c", "exec '$programs/libxes2rayd.so' $argument"))

    /** Has xes2rayd print all it can find out. */
    open fun report(root: Boolean): Partner {
        val home = ProxyVpn.homeIn(this).path
        return if (root) daemon("report '$home'") else ChildProgram(listOf("$programs/libxes2rayd.so", "report", home))
    }

    protected open fun vpn(start: Boolean): Partner? {
        val door = File(ProxyVpn.homeIn(this), "ctl.sock").path
        if (start) startVpn()
        val end = SystemClock.elapsedRealtime() + PATIENCE
        while (true) {
            try {
                return Listener(door)
            } catch (e: IOException) {
                if (!start) return null
                // Usually it takes no more than a few tenths of a second.
                if (SystemClock.elapsedRealtime() > end) throw IOException("the service with the VPN does not start", e)
                Thread.sleep(20)
            }
        }
    }

    private fun startVpn() {
        val intent = Intent(this, ProxyVpn::class.java).setAction(ProxyVpn.BY_SCREENS)
        try {
            startService(intent)
        } catch (_: IllegalStateException) {
            // Android thinks that nobody can see the app, so the service has to be seen.
            startForegroundService(intent.putExtra(ProxyVpn.SEEN, true))
        }
    }

    private companion object {
        /** In milliseconds. */
        const val PATIENCE = 10_000
    }
}

val Context.model: Model get() = (applicationContext as App).model
