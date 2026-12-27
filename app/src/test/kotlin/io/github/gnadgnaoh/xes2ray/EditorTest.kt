package io.github.gnadgnaoh.xes2ray

import android.app.Application
import android.os.Looper
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.proxy.FakeDaemon
import io.github.gnadgnaoh.xes2ray.ui.Editor
import io.github.gnadgnaoh.xes2ray.ui.Theme
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.serialization.json.jsonObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

private const val START = """{"protocol":"vless","settings":{"address":"a.example.com","port":443,"id":"00000000-0000-4000-8000-000000000001"},"streamSettings":{"security":"tls"}}"""

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], qualifiers = "en-w411dp-h891dp-xhdpi", application = Application::class)
class EditorTest {
    @get:Rule val compose = createComposeRule()
    private val rotation = StateRestorationTester(compose)

    private val directory = kotlin.io.path.createTempDirectory("editor").toFile()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val model = Model(directory, directory, CoreProgram(File("/nothing")), scope, vpn = { null }) { FakeDaemon().call() }
    private val server = Server("a", "A", AppJson.parseToJsonElement(START).jsonObject)
    private var closed = false

    @Before
    fun open() {
        until { model.store.library.value != null }
        model.store.change { it.plus(server) }
        val library: Library = model.store.library.value!!
        rotation.setContent { Theme { Editor(model, library, "a") { closed = true } } }
    }

    @After
    fun stop() {
        scope.cancel()
        directory.deleteRecursively()
    }

    private fun until(holds: () -> Boolean) = compose.waitUntil(5000) {
        shadowOf(Looper.getMainLooper()).idle()
        holds()
    }

    private fun box(name: String): SemanticsNodeInteraction = compose.onNode(hasText(name, substring = true) and hasSetTextAction()).performScrollTo()

    private fun tap(name: String) = compose.onAllNodesWithText(name).onLast().performClick()

    private fun save() {
        compose.onNodeWithText("Save").performClick()
        until { closed }
    }

    private val saved get() = model.store.library.value!!.server!!.outbound.toString()

    @Test
    fun `changes end up in the server`() {
        box("Port").performTextReplacement("8443")
        compose.onNodeWithText("RAW (plain TCP)").performScrollTo().performClick()
        tap("WebSocket")
        box("Path").performTextReplacement("/chat")
        save()
        assertEquals(
            START.replace("443", "8443").replace(""""security":"tls"""", """"security":"tls","network":"ws","wsSettings":{"path":"/chat"}"""),
            saved,
        )
    }

    @Test
    fun `nothing is lost when the phone is turned`() {
        box("Port").performTextReplacement("no port")
        box("Address").performTextReplacement("b.example.com")
        rotation.emulateSavedInstanceStateRestore()
        compose.onNodeWithText("b.example.com").assertExists()
        compose.onNodeWithText("no port").assertExists()
        // A server with a wrong port is not saved.
        compose.onNodeWithText("Save").performClick()
        compose.waitForIdle()
        assertFalse(closed)
        assertEquals(START, saved)
        box("Port").performTextReplacement("8443")
        save()
        assertEquals(START.replace("443", "8443").replace("a.example", "b.example"), saved)
    }

    @Test
    fun `an emptied box is as if it had never been filled`() {
        box("SNI (server name)").performTextReplacement("b.example.com")
        box("SNI (server name)").performTextReplacement("")
        save()
        assertEquals(START, saved)
    }

    @Test
    fun `lists grow and shrink`() {
        compose.onNodeWithText("Disguise and QUIC").performScrollTo().performClick()
        repeat(2) { compose.onAllNodesWithText("Add").onLast().performScrollTo().performClick() }
        compose.onNodeWithText("2").assertExists()
        compose.onAllNodesWithContentDescription("Delete").onFirst().performScrollTo().performClick()
        compose.onNodeWithText("2").assertDoesNotExist()
        compose.onNodeWithContentDescription("Back").performClick()
        compose.onNodeWithText("Discard the changes?").assertExists()
        tap("Discard")
        until { closed }
        assertEquals(START, saved)
    }

    @Test
    fun `json can be edited, too`() {
        compose.onNodeWithContentDescription("Edit as JSON").performClick()
        val whole = compose.onNode(hasSetTextAction())
        whole.performTextReplacement("""{"protocol":"vmess"}""")
        compose.onNodeWithText("Save").performClick()
        assertFalse(closed)
        whole.performTextReplacement(START.replace("a.example", "c.example"))
        compose.onNodeWithContentDescription("Edit as a form").performClick()
        compose.onNodeWithText("c.example.com").assertExists()
        save()
        assertTrue("c.example.com" in saved)
    }
}
