package io.github.gnadgnaoh.xes2ray

import android.app.Application
import android.content.Context
import io.github.gnadgnaoh.xes2ray.core.check.XrayProgram
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.proxy.RootProgram
import io.github.gnadgnaoh.xes2ray.system.ToggleTile
import java.io.File
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

open class App : Application() {
    lateinit var model: Model
        private set

    // Android only unpacks programs that look like libraries.
    private val programs get() = applicationInfo.nativeLibraryDir

    override fun onCreate() {
        super.onCreate()
        model = Model(filesDir, cacheDir, XrayProgram(File(programs, "libxray.so")), MainScope(), ::daemon)
        model.scope.launch {
            model.store.library.filterNotNull().map { it.on to it.server?.name }.distinctUntilChanged().collect { ToggleTile.update(this@App) }
        }
    }

    protected open fun daemon(argument: String): Partner = RootProgram("exec '$programs/libxes2rayd.so' $argument")
}

val Context.model: Model get() = (applicationContext as App).model
