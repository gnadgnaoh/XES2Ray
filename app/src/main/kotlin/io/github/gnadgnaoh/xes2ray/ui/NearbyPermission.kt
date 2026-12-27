package io.github.gnadgnaoh.xes2ray.ui

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.system.isShutOut

typealias WithNearby = (servers: List<Server>, action: () -> Unit) -> Unit

/** What it returns does something with servers. If one of them is at home, Android asks the user about that first. */
@Composable
fun rememberNearbyPermission(library: Library): WithNearby {
    val context = LocalContext.current
    var next by remember { mutableStateOf({}) }
    // After a no the others still work.
    val question = rememberLauncherForActivityResult(RequestPermission()) { next() }
    return { servers, action ->
        if (context.isShutOut() && servers.any(library::isNearby)) {
            next = action
            question.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        } else {
            action()
        }
    }
}
