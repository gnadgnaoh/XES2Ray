package io.github.gnadgnaoh.xes2ray.ui

import android.app.Activity
import android.content.ActivityNotFoundException
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.data.News

/** What it returns does something as soon as the user allows the app to have a VPN. Android asks only once. */
@Composable
fun rememberVpnPermission(model: Model): (action: () -> Unit) -> Unit {
    val context = LocalContext.current
    var next by remember { mutableStateOf({}) }
    val question = rememberLauncherForActivityResult(StartActivityForResult()) { if (it.resultCode == Activity.RESULT_OK) next() else refused(model) }
    return { action ->
        val intent = VpnService.prepare(context)
        if (intent == null) {
            action()
        } else {
            next = action
            try {
                question.launch(intent)
            } catch (_: ActivityNotFoundException) {
                model.tell(News(Text("This phone cannot have a VPN", "Máy này không hỗ trợ VPN")))
            }
        }
    }
}

/** Android also refuses without asking the user. */
private fun refused(model: Model) = model.tell(
    News(
        Text("Android did not allow the VPN", "Android chưa cho phép VPN"),
        listOf(
            Text(
                "If there was no question, another app may be set as always-on VPN. Switch that off in the VPN settings of Android first.",
                "Nếu không thấy câu hỏi nào, có thể một app khác đang được đặt là VPN luôn bật. Hãy tắt mục đó trong cài đặt VPN của Android trước.",
            ),
        ),
    ),
)
