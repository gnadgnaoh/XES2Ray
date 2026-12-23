package io.github.gnadgnaoh.xes2ray.ui

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PersistableBundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts.PickVisualMedia
import androidx.activity.result.contract.ActivityResultContracts.TakePicture
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FloatingActionButtonMenu
import androidx.compose.material3.FloatingActionButtonMenuItem
import androidx.compose.material3.FloatingActionButtonMenuScope
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.ToggleFloatingActionButton
import androidx.compose.material3.ToggleFloatingActionButtonDefaults.animateIcon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.link.webAddress
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import io.github.gnadgnaoh.xes2ray.data.News
import io.github.gnadgnaoh.xes2ray.data.Qr
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** All ways to get a server. */
@Composable
fun AddMenu(model: Model, go: (Place) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    var asking by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    fun read(picture: Uri) {
        scope.launch {
            val texts = try {
                withContext(Dispatchers.IO) { Qr.read(context.contentResolver, picture) }
            } catch (_: IOException) {
                emptyList()
            }
            if (texts.isEmpty()) model.tell(News(Text("There is no QR code in this picture", "Không thấy mã QR trong ảnh này"))) else model.add(texts.joinToString("\n"))
        }
    }
    val pick = rememberLauncherForActivityResult(PickVisualMedia()) { it?.let(::read) }
    val photo by remember {
        lazy {
            val directory = File(context.cacheDir, "photos").apply { mkdirs() }
            addressOf(context, File(directory, "code.jpg"))
        }
    }
    val camera = rememberLauncherForActivityResult(TakePicture()) { if (it) read(photo) }

    @Composable
    fun FloatingActionButtonMenuScope.Way(icon: Int, name: String, action: () -> Unit) =
        FloatingActionButtonMenuItem({ open = false; action() }, { Text(name) }, { Icon(icon) })

    BackHandler(open) { open = false }
    FloatingActionButtonMenu(
        open,
        {
            ToggleFloatingActionButton(open, { open = it }) {
                Icon(if (checkedProgress > 0.5f) R.drawable.ic_close else R.drawable.ic_add, t("Add a server", "Thêm máy chủ"), Modifier.animateIcon({ checkedProgress }))
            }
        },
    ) {
        Way(R.drawable.ic_paste, t("Paste", "Dán")) {
            scope.launch {
                val text = clipboard.getClipEntry()?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)
                if (text.isNullOrBlank()) model.tell(News(Text("Nothing has been copied", "Chưa sao chép gì cả"))) else model.add(text.toString())
            }
        }
        Way(R.drawable.ic_image, t("QR code in a picture", "Mã QR trong ảnh")) { pick.launch(PickVisualMediaRequest(PickVisualMedia.ImageOnly)) }
        Way(R.drawable.ic_photo, t("Photograph a QR code", "Chụp mã QR")) {
            try {
                camera.launch(photo)
            } catch (_: ActivityNotFoundException) {
                model.tell(News(Text("There is no camera app", "Máy không có app camera")))
            }
        }
        Way(R.drawable.ic_subscription, t("Subscription", "Gói đăng ký")) { asking = true }
        Way(R.drawable.ic_edit, t("By hand", "Nhập tay")) { go(Place.Editor(null)) }
    }
    if (asking) SubscriptionDialog(model, null) { asking = false }
}

/** For [old], or for a new one. */
@Composable
fun SubscriptionDialog(model: Model, old: Subscription?, close: () -> Unit) {
    var name by rememberSaveable { mutableStateOf(old?.name.orEmpty()) }
    var url by rememberSaveable { mutableStateOf(old?.url.orEmpty()) }
    val address = webAddress(url)
    fun save() {
        close()
        if (address == null) return
        val new = (old ?: return model.subscriptions.add(address)).copy(name = name, url = address)
        model.store.change { it.copy(subscriptions = it.subscriptions.map { each -> if (each.id == old.id) new else each }) }
        if (address != old.url || name.isBlank()) model.subscriptions.update(new)
    }
    AlertDialog(
        close,
        confirmButton = { TextButton(::save, enabled = address != null) { Text(if (old == null) t("Add", "Thêm") else t("Save", "Lưu")) } },
        dismissButton = { TextButton(close) { Text(t("Cancel", "Hủy")) } },
        title = { Text(t("Subscription", "Gói đăng ký")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    url, { url = it }, Modifier.fillMaxWidth(),
                    label = { Text(t("Address", "Địa chỉ")) }, placeholder = { Text("https://…") },
                    isError = url.isNotBlank() && address == null, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), maxLines = 4,
                )
                if (old != null) OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), label = { Text(t("Name", "Tên")) }, singleLine = true)
            }
        },
    )
}

/** Shows the link to [server] and its QR code. */
@Composable
fun ShareSheet(server: Server, close: () -> Unit) = ModalBottomSheet(close) {
    val link = remember(server) { VlessLink.write(server.name, server.outbound, server.extras) }
    val lost = remember(server) { VlessLink.lostBy(server.outbound) }
    val code = remember(link) { Qr.of(link)?.asImageBitmap() }
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, bottom = 24.dp),
        Arrangement.spacedBy(16.dp), Alignment.CenterHorizontally,
    ) {
        Text(server.name, style = MaterialTheme.typography.titleLarge)
        if (code != null) {
            Image(
                code, t("QR code of the link", "Mã QR của link"),
                Modifier.widthIn(max = 280.dp).fillMaxWidth().aspectRatio(1f).clip(MaterialTheme.shapes.large), filterQuality = FilterQuality.None,
            )
        } else {
            Text(t("The link is too long for a QR code.", "Link quá dài, không tạo được mã QR."))
        }
        SelectionContainer { Text(link, maxLines = 4, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
        if (lost.isNotEmpty()) {
            Text(
                t("A link cannot carry these settings: ", "Link không mang theo được các mục: ") + lost.joinToString(),
                color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(
            t("Whoever has this link can use your server.", "Ai có link này đều dùng được máy chủ của bạn."),
            color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            FilledTonalButton({ scope.launch { clipboard.setClipEntry(secret(link)) } }) { Text(t("Copy", "Sao chép")) }
            Button({ send(context, link) }) { Text(t("Send", "Gửi")) }
        }
    }
}

/** Android does not show the content of this when it is copied. Before Android 13 that means nothing. */
@SuppressLint("InlinedApi")
private fun secret(text: String): ClipEntry {
    val clip = ClipData.newPlainText("XES2Ray", text)
    clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    return ClipEntry(clip)
}

/** Hands [text] to an app that the user picks. */
fun send(context: Context, text: String) = send(context) { putExtra(Intent.EXTRA_TEXT, text) }

/** The same with a [file] that is in one of our shared directories. */
fun send(context: Context, file: File) = send(context) {
    val address = addressOf(context, file)
    // Android only shows what it is if it is in here, too.
    clipData = ClipData.newRawUri(file.name, address)
    putExtra(Intent.EXTRA_STREAM, address).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
}

private fun send(context: Context, fill: Intent.() -> Unit) =
    context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").apply(fill), null))

/** By which other apps can use one of our files. */
private fun addressOf(context: Context, file: File) = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
