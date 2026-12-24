package io.github.gnadgnaoh.xes2ray.data

import java.time.DateTimeException
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** One line of the log. [time] is that of the user's clock. */
data class LogLine(val time: String, val level: String, val text: String) {
    val isProblem get() = level == "Warning" || level == "Error"
}

/** Lines about connections and names have no level. */
private val form = Regex("""(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(?:\.\d+)? (?:\[(\w+)] )?(.*)""")
private val written = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss")
private val shown = DateTimeFormatter.ofPattern("HH:mm:ss")

/** Takes apart what the cores and xes2rayd write, both in UTC. */
fun readLog(text: String, zone: ZoneId = ZoneId.systemDefault()): List<LogLine> = text.lines().filter(String::isNotBlank).map { line ->
    val (time, level, message) = form.matchEntire(line)?.destructured ?: return@map LogLine("", "", line)
    try {
        LogLine(LocalDateTime.parse(time, written).atZone(ZoneOffset.UTC).withZoneSameInstant(zone).format(shown), level, message)
    } catch (_: DateTimeException) {
        LogLine("", level, message)
    }
}
