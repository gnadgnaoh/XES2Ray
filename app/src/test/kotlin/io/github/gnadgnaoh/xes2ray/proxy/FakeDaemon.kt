package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.Traffic
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.text
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.channels.Channels
import java.nio.channels.Pipe
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject

/** Follows every plan, in name only. */
class FakeDaemon {
    /** One for a VPN only runs after somebody has started it. */
    @Volatile var runs = false

    /** How many conversations it is going to end before it says anything. */
    @Volatile var hurry = 0
    @Volatile var calls = 0
    @Volatile var open = 0
    @Volatile var failure: String? = null
    @Volatile var refuses: String? = null
    @Volatile var refusesToStop = false

    /** Those that the kernel cannot do. */
    @Volatile var impossible = emptySet<String>()
    val asked = CopyOnWriteArrayList<String>()

    /** What a plan does not tell. */
    @Volatile var example = Status(Status.State.On)
    @Volatile var traffic = Traffic(1, 5)
    @Volatile var log = "old\n"

    /** That of the core. */
    @Volatile var coreLog = "old core\n"

    private var status = Status()
    private var line: Conversation? = null

    fun call(): Partner {
        calls++
        Thread.sleep(20)
        if (failure == "none") throw IOException("no such file")
        return Conversation().also { line = it }
    }

    fun find(start: Boolean): Partner? {
        runs = runs || start
        return if (runs) call() else null
    }

    fun hangUp() = line!!.end()

    /** The service tells a new one what to do. */
    fun goOn() {
        status = example
        line!!.tell()
    }

    /** With all it knew. */
    fun end() {
        runs = false
        status = Status()
        hangUp()
    }

    private inner class Conversation : Partner {
        private val up = Pipe.open()
        private val down = Pipe.open()
        override val input = Channels.newInputStream(down.source())
        override val output = Channels.newOutputStream(up.sink())
        override val lastWords get() = if (failure == "denied") "Permission denied" else ""

        private val requests = DataInputStream(Channels.newInputStream(up.source()))
        private val answers = DataOutputStream(Channels.newOutputStream(down.sink()))

        init {
            thread(isDaemon = true) {
                open++
                try {
                    if (failure == "failure") say(json("event" to "failure", "data" to "cannot start")) else if (failure == null && hurry-- <= 0) serve()
                } catch (_: IOException) {
                    // The app has hung up.
                }
                open--
                end()
            }
        }

        private fun serve() {
            tell()
            while (true) {
                val call = AppJson.parseToJsonElement(ByteArray(requests.readInt()).also(requests::readFully).decodeToString()).jsonObject
                asked += call.text("method")!!
                val result = when (call.text("method")) {
                    "start" -> start(call.obj("params")!!)
                    "stop" -> stop()
                    "traffic" -> json("result" to AppJson.encodeToJsonElement(traffic)).also { asked -= "traffic" }
                    "core" -> json("result" to coreLog)
                    else -> json("result" to log)
                }
                say(JsonObject(result + ("id" to call["id"]!!)))
                if (call.text("params.follow") == "true") for (event in listOf("core", "log")) say(json("event" to event, "data" to "new $event\n"))
                tell()
            }
        }

        private fun start(plan: JsonObject): JsonObject {
            val name = plan.text("name")
            if (name == refuses) return json("error" to "no $name")
            if (plan.text("mode") in impossible) return json("error" to "the kernel refuses the rules: no TPROXY")
            status = example.copy(plan = plan.text("id"), name = name)
            return json("result" to json())
        }

        private fun stop(): JsonObject {
            if (refusesToStop) return json("error" to "not now")
            status = Status()
            return json("result" to json())
        }

        fun tell() = say(json("event" to "status", "data" to AppJson.encodeToJsonElement(status)))

        private fun say(message: JsonObject) {
            val bytes = message.toString().encodeToByteArray()
            answers.writeInt(bytes.size)
            answers.write(bytes)
        }

        fun end() = listOf(up.source(), down.sink()).forEach { it.close() }

        override fun close() = output.close()
    }
}
