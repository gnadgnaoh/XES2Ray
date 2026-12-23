package io.github.gnadgnaoh.xes2ray.system

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.github.gnadgnaoh.xes2ray.MainActivity
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.model
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch

/** Switches the proxy in the quick settings. Android only asks how it looks when [update] tells it to. */
class ToggleTile : TileService() {
    private var watching: Job? = null

    override fun onStartListening() {
        watching?.cancel()
        watching = model.scope.launch {
            combine(model.store.library.filterNotNull(), model.proxy.state) { library, state ->
                Triple(state.wanted ?: library.on, state.wanted != null, library.server?.name)
            }.collect { (on, busy, server) -> show(on, busy, server) }
        }
    }

    override fun onStopListening() {
        watching?.cancel()
    }

    override fun onClick() {
        model.scope.launch {
            // Android may have started the app just for this.
            val library = model.store.loaded()
            val on = model.proxy.state.value.wanted ?: library.on
            note("the tile was tapped while the proxy was on: $on")
            // Only the app can explain what is missing.
            if (on || isReady(library)) model.proxy.switch(!on) else open()
        }
    }

    private fun isReady(library: Library): Boolean {
        if (library.server == null) return false
        return if (library.settings.mode.needsRoot) library.rooted else VpnService.prepare(this) == null
    }

    private fun show(on: Boolean, busy: Boolean, server: String?) {
        val tile = qsTile ?: return
        tile.state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = if (busy) "…" else server
        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun open() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        fun update(context: Context) = requestListeningState(context, ComponentName(context, ToggleTile::class.java))
    }
}
