package io.github.gnadgnaoh.xes2ray.core.daemon

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.text
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject

/** What the proxy is doing. */
@Serializable
data class Status(
    val state: State = State.Off,
    /** [Plan.id] of the plan that is followed. */
    val plan: String? = null,
    /** Name of the server. */
    val name: String? = null,
    /** When it was switched on, on the clock that counts from the start of the phone, in milliseconds. */
    val since: Long? = null,
    /** The interface that leads to the internet. */
    @SerialName("interface") val device: String? = null,
    val kind: Kind? = null,
    /** Interfaces with devices that use the internet of this phone. */
    val tethered: List<String> = emptyList(),
    /** Why there is no proxy right now. */
    val problem: String? = null,
    val withoutIpv6: String? = null,
) {
    @Serializable
    enum class State {
        @SerialName("off") Off,
        @SerialName("on") On,

        /** The proxy is not wanted on this network. */
        @SerialName("paused") Paused,

        /** It has failed too often, and will be tried again later. */
        @SerialName("down") Down,
    }

    @Serializable
    enum class Kind {
        @SerialName("wifi") Wifi,
        @SerialName("mobile") Mobile,
        @SerialName("wired") Wired,
        @SerialName("vpn") Vpn,
    }
}

/** Bytes since the proxy was switched on, through it and past it. */
@Serializable
data class Traffic(val up: Long = 0, val down: Long = 0, val directUp: Long = 0, val directDown: Long = 0)

/** What comes from the daemon. */
sealed interface Message {
    /** To the request with this number. */
    class Answer(val id: Int, val result: JsonElement) : Message
    class Refusal(val id: Int, val reason: String) : Message
    class NewStatus(val status: Status) : Message
    class NewLog(val lines: String) : Message

    /** There is no daemon, and this is why. */
    class Failure(val reason: String) : Message
}

/** Exchanges messages with xes2rayd: JSON with its length in front. */
class Messages(input: InputStream, output: OutputStream) {
    private val input = DataInputStream(input.buffered())
    private val output = DataOutputStream(output.buffered())

    fun send(id: Int, method: String, params: JsonObject = EmptyObject) {
        val bytes = json("id" to id, "method" to method, "params" to params).toString().encodeToByteArray()
        output.writeInt(bytes.size)
        output.write(bytes)
        output.flush()
    }

    /** Waits for the next message. Null is the end. */
    fun next(): Message? {
        val length = try {
            input.readInt()
        } catch (_: EOFException) {
            return null
        }
        // Without root there may be some other text.
        if (length !in 0..LONGEST) throw IOException("this is not xes2rayd")
        val bytes = ByteArray(length).also(input::readFully)
        return read(AppJson.parseToJsonElement(bytes.decodeToString()).jsonObject)
    }

    private fun read(message: JsonObject): Message {
        val id = message.text("id")?.toInt()
        val data = message["data"] ?: JsonNull
        return when {
            id != null -> message.text("error")?.let { Message.Refusal(id, it) } ?: Message.Answer(id, message["result"] ?: JsonNull)
            message.text("event") == "status" -> Message.NewStatus(if (data is JsonNull) Status() else AppJson.decodeFromJsonElement(data))
            message.text("event") == "log" -> Message.NewLog(message.text("data").orEmpty())
            message.text("event") == "failure" -> Message.Failure(message.text("data").orEmpty())
            else -> throw IOException("xes2rayd said something unknown")
        }
    }

    private companion object {
        const val LONGEST = 16 shl 20
    }
}
