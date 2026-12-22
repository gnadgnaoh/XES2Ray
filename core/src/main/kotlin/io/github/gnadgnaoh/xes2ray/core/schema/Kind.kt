package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.PrettyJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.jsonList
import io.github.gnadgnaoh.xes2ray.core.text
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** What came out of the text a person typed. */
sealed interface Parsed {
    data class Ok(val value: JsonElement) : Parsed
    data class Bad(val why: Text) : Parsed
}

/** One entry of a [Kind.Choice]. A null [value] leaves the key out, so Xray uses its own default. */
class Option(val value: JsonElement?, val name: Text)

/** How a value is shown, typed and checked. */
sealed interface Kind {
    /** Text for the input box. */
    fun show(value: JsonElement): String = (value as? JsonPrimitive)?.content ?: value.toString()

    /** JSON for [text], which is never blank: a blank box means the key is absent. */
    fun read(text: String): Parsed

    /** [byDefault] is what Xray does when the key is absent. */
    class Switch(val byDefault: Boolean = false) : Kind {
        override fun read(text: String) = when (text) {
            "true" -> Parsed.Ok(JsonPrimitive(true))
            "false" -> Parsed.Ok(JsonPrimitive(false))
            else -> Parsed.Bad(Text("Must be on or off", "Phải là bật hoặc tắt"))
        }
    }

    class Line(val check: Check = { null }, val secret: Boolean = false, val clean: (String) -> String = String::trim) : Kind {
        override fun read(text: String): Parsed {
            val line = clean(text)
            return check(line)?.let(Parsed::Bad) ?: Parsed.Ok(JsonPrimitive(line))
        }
    }

    class Whole(val range: LongRange, val unit: String = "") : Kind {
        override fun read(text: String): Parsed {
            val number = text.trim().toLongOrNull()
            return if (number != null && number in range) Parsed.Ok(JsonPrimitive(number)) else outside(range)
        }
    }

    /** Xray's Int32Range: "100" or "100-1000", one value picked at random each time. With [asText] even a single number is written as text. */
    class Span(val range: LongRange, val unit: String = "", val asText: Boolean = false) : Kind {
        override fun read(text: String): Parsed {
            val ends = text.split('-').map { it.trim().toLongOrNull() ?: return outside(range) }
            if (ends.size > 2 || ends.any { it !in range }) return outside(range)
            return Parsed.Ok(if (ends.first() == ends.last() && !asText) JsonPrimitive(ends.first()) else JsonPrimitive(ends.distinct().joinToString("-")))
        }
    }

    /** With [free], values outside the list may be typed as well. */
    class Choice(val options: List<Option>, val free: Boolean = false) : Kind {
        override fun read(text: String): Parsed {
            val known = options.find { it.value != null && show(it.value) == text }?.value
            return when {
                known != null -> Parsed.Ok(known)
                free -> Parsed.Ok(JsonPrimitive(text.trim()))
                else -> Parsed.Bad(Text("Pick one from the list", "Hãy chọn trong danh sách"))
            }
        }
    }

    /** Array of strings, one per line. */
    class Lines(val check: Check = { null }, val secret: Boolean = false) : Kind {
        override fun show(value: JsonElement) = strings(value).joinToString("\n")

        override fun read(text: String): Parsed {
            val lines = text.lines().map(String::trim).filter(String::isNotEmpty)
            lines.firstNotNullOfOrNull(check)?.let { return Parsed.Bad(it) }
            return Parsed.Ok(jsonList(*lines.toTypedArray()))
        }
    }

    /** Array of exactly [count] numbers, separated by commas. */
    class Numbers(val count: Int, val range: LongRange) : Kind {
        override fun show(value: JsonElement) = strings(value).joinToString(", ")

        override fun read(text: String): Parsed {
            val numbers = text.split(',', ' ').filter(String::isNotBlank).map { it.trim().toLongOrNull() }
            if (numbers.size != count) {
                return Parsed.Bad(Text("Needs $count numbers separated by commas", "Cần $count số, cách nhau bằng dấu phẩy"))
            }
            if (numbers.any { it == null || it !in range }) return outside(range)
            return Parsed.Ok(JsonArray(numbers.map(::JsonPrimitive)))
        }
    }

    /** HTTP headers and the like, one "Name: value" per line. With [lists], every name maps to an array of values. */
    class Headers(val lists: Boolean = false, val hostAllowed: Boolean = false, val check: Check = { null }) : Kind {
        override fun show(value: JsonElement) = (value as? JsonObject).orEmpty().entries.joinToString("\n") { (name, content) ->
            strings(content).joinToString("\n") { "$name: $it" }
        }

        override fun read(text: String): Parsed {
            val pairs = text.lines().filter(String::isNotBlank).map {
                val name = it.substringBefore(':').trim()
                if (':' !in it || name.isEmpty() || name.any { c -> c <= ' ' || c > '~' }) {
                    return Parsed.Bad(Text("Write one \"Name: value\" per line", "Mỗi dòng ghi một \"Tên: giá trị\""))
                }
                name to it.substringAfter(':').trim()
            }
            pairs.firstNotNullOfOrNull { check(it.second) }?.let { return Parsed.Bad(it) }
            if (!hostAllowed && pairs.any { (name, _) -> name.equals("host", ignoreCase = true) }) {
                return Parsed.Bad(Text("Put the host in its own field", "Hãy điền host vào ô Host riêng"))
            }
            if (lists) return Parsed.Ok(json(*pairs.groupBy({ it.first }, { it.second }).toList().toTypedArray()))
            if (pairs.distinctBy { it.first }.size != pairs.size) {
                return Parsed.Bad(Text("A name appears twice", "Có tên bị lặp lại"))
            }
            return Parsed.Ok(json(*pairs.toTypedArray()))
        }
    }

    /** PEM certificates of a private CA, stored as Xray's `certificates` array. */
    data object Authorities : Kind {
        override fun show(value: JsonElement) = (value as? JsonArray).orEmpty().joinToString("\n") {
            strings((it as? JsonObject)?.get("certificate") ?: return@joinToString "").joinToString("\n")
        }

        override fun read(text: String): Parsed {
            val lines = text.lines().map(String::trim).filter(String::isNotEmpty)
            // Xray skips a certificate it cannot read without a word, so that has to be noticed here.
            val readable = "-----BEGIN CERTIFICATE-----" in lines && try {
                val pem = lines.joinToString("\n", postfix = "\n").byteInputStream()
                CertificateFactory.getInstance("X.509").generateCertificates(pem).isNotEmpty()
            } catch (e: CertificateException) {
                false
            }
            if (readable) return Parsed.Ok(jsonList(json("usage" to "verify", "certificate" to lines)))
            return Parsed.Bad(
                Text(
                    "Paste the whole PEM text, from BEGIN CERTIFICATE to END CERTIFICATE",
                    "Hãy dán trọn đoạn PEM, từ BEGIN CERTIFICATE đến END CERTIFICATE",
                ),
            )
        }
    }

    /** Array of objects that all have the same [fields]. */
    class Records(val fields: List<Field>) : Kind {
        override fun read(text: String) = jsonOf<JsonArray>(text)
    }

    /** Array of `{type, settings}`, each type with fields of its own. */
    class Layers(val types: List<Layer>) : Kind {
        override fun read(text: String) = jsonOf<JsonArray>(text)
    }

    /** An object that is either absent or present. Its own fields are in sections that show up with it. */
    class Part(val initial: JsonObject) : Kind {
        override fun read(text: String) = jsonOf<JsonObject>(text)
    }

    /** JSON typed by hand, for structures that are too rare to deserve a form. */
    class Raw(val example: String) : Kind {
        override fun show(value: JsonElement) = PrettyJson.encodeToString(JsonElement.serializer(), value)

        override fun read(text: String) = jsonOf<JsonElement>(text)
    }
}

/** One disguise type of a [Kind.Layers] list. Field paths are relative to its `settings`. */
class Layer(val type: String, val name: Text, val help: Text, val fields: List<Field>)

/** Strings in [value], which Xray's StringList writes as an array or as one comma separated string. */
internal fun strings(value: JsonElement): List<String> = when (value) {
    is JsonArray -> value.map { (it as? JsonPrimitive)?.content ?: it.toString() }
    is JsonPrimitive -> value.content.split(',').map(String::trim).filter(String::isNotEmpty)
    is JsonObject -> emptyList()
}

private fun outside(range: LongRange) = Parsed.Bad(
    if (range.last == Long.MAX_VALUE) {
        Text("Must be ${range.first} or more", "Phải từ ${range.first} trở lên")
    } else {
        Text("Must be between ${range.first} and ${range.last}", "Phải nằm trong khoảng ${range.first} đến ${range.last}")
    },
)

private inline fun <reified T : JsonElement> jsonOf(text: String): Parsed {
    val value = try {
        AppJson.parseToJsonElement(text)
    } catch (e: SerializationException) {
        return Parsed.Bad(Text("Not valid JSON", "Không phải JSON hợp lệ"))
    }
    return if (value is T) Parsed.Ok(value) else Parsed.Bad(Text("Wrong kind of JSON", "Sai kiểu JSON"))
}
