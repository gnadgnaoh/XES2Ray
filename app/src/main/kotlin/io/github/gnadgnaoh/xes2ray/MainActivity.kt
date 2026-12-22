package io.github.gnadgnaoh.xes2ray

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.lifecycleScope
import io.github.gnadgnaoh.xes2ray.ui.Screens
import io.github.gnadgnaoh.xes2ray.ui.Theme
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) take(intent)
        setContent { Theme { Screens(model) } }
    }

    override fun onStart() {
        super.onStart()
        model.proxy.enter()
        model.subscriptions.refresh()
        ProblemReceiver.dismiss(this)
    }

    override fun onStop() {
        super.onStop()
        model.proxy.leave()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    /** Servers can come from a link in another app, or from text that is shared with this one. */
    private fun take(intent: Intent) {
        val text = when (intent.action) {
            Intent.ACTION_VIEW -> intent.dataString
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> null
        } ?: return
        lifecycleScope.launch {
            model.store.loaded()
            model.add(text)
        }
    }
}
