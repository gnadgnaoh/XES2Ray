package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.Core
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import kotlinx.serialization.json.JsonNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class MessagesTest {
    private fun frame(text: String) = ByteBuffer.allocate(4).putInt(text.encodeToByteArray().size).array() + text.encodeToByteArray()

    private fun hearing(vararg texts: String) =
        Messages(ByteArrayInputStream(texts.map(::frame).fold(byteArrayOf()) { all, one -> all + one }), ByteArrayOutputStream())

    @Test
    fun `requests have their length in front`() {
        val output = ByteArrayOutputStream()
        Messages(ByteArrayInputStream(byteArrayOf()), output).send(7, "log", json("follow" to true))
        assertEquals(frame("""{"id":7,"method":"log","params":{"follow":true}}""").toList(), output.toByteArray().toList())
    }

    @Test
    fun `everything the daemon says is understood`() {
        val messages = hearing(
            """{"event":"status","data":null}""",
            """{"event":"status","data":{"state":"on","plan":"f00d","name":"Hà Nội","since":1234,"interface":"wlan0","kind":"wifi","wifi":"Nhà","tethered":["ap0"],"problem":null,"withoutIpv6":null}}""",
            """{"event":"status","data":{"state":"on","core":"xray","standIn":"mux needs Xray","mistake":"src/a.rs:1: oh"}}""",
            """{"event":"log","data":"a\nb\n"}""",
            """{"event":"core","data":"c\n"}""",
            """{"id":1,"result":null}""",
            """{"id":2,"error":"no such app"}""",
            """{"event":"failure","data":"no kernel"}""",
        )
        assertEquals(Status(), (messages.next() as Message.NewStatus).status)
        val status = Status(Status.State.On, "f00d", "Hà Nội", 1234, "wlan0", Status.Kind.Wifi, "Nhà", listOf("ap0"))
        assertEquals(status, (messages.next() as Message.NewStatus).status)
        val other = Status(Status.State.On, core = Core.Xray, standIn = "mux needs Xray", mistake = "src/a.rs:1: oh")
        assertEquals(other, (messages.next() as Message.NewStatus).status)
        for ((lines, ofCore) in listOf("a\nb\n" to false, "c\n" to true)) {
            val news = messages.next() as Message.NewLog
            assertEquals(lines to ofCore, news.lines to news.ofCore)
        }
        assertEquals(JsonNull, (messages.next() as Message.Answer).result)
        assertEquals("no such app", (messages.next() as Message.Refusal).reason)
        assertEquals("no kernel", (messages.next() as Message.Failure).reason)
        assertNull(messages.next())
    }

    @Test
    fun `other programs are not mistaken for the daemon`() {
        val denied = Messages(ByteArrayInputStream("Permission denied\n".encodeToByteArray()), ByteArrayOutputStream())
        assertThrows(IOException::class.java) { denied.next() }
        val cut = Messages(ByteArrayInputStream(frame("{}").dropLast(1).toByteArray()), ByteArrayOutputStream())
        assertThrows(EOFException::class.java) { cut.next() }
    }
}
