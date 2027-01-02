package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.assertSameAsFile
import io.github.gnadgnaoh.xes2ray.core.link.jsonOf
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test

/** Compares the server editor with the options Xray really has, as written by `xray/fields.sh`. */
class UpstreamFieldsTest {
    private val upstream = flatten(jsonOf(javaClass.getResource("/xray-fields.json")!!.readText()), "")

    private val editor = sectionsOf(jsonOf("""{"protocol":"vless"}"""))
        .filterNot { it.id.startsWith("download") }
        .flatMap { section -> section.fields.flatMap { paths(it, if (section.scope.isEmpty()) "" else section.scope + ".") } }
        .toMap()

    /** Fields where JSON or a certificate is typed in, which covers every option below them. */
    private val whole = editor.filterValues { it is Kind.Raw || it is Kind.Authorities }.keys

    /** Options without a form, and why. */
    private val leftOut = mapOf(
        "only for servers" to listOf(
            "streamSettings.tlsSettings.(rejectUnknownSni|echServerKeys)",
            "streamSettings.realitySettings.(show|target|dest|type|xver|serverNames|privateKey|minClientVer|maxClientVer|maxTimeDiff|shortIds|mldsa65Seed|limitFallback.*)",
            "streamSettings.xhttpSettings.(noSSEHeader|scMaxBufferedPosts|scStreamUpServerSecs|serverMaxHeaderBytes)",
            "streamSettings.(raw|ws|httpupgrade)Settings.acceptProxyProtocol",
            "streamSettings.hysteriaSettings.masquerade.*",
            "streamSettings.finalmask.(tcp|udp).filter.*",
            "streamSettings.finalmask.quicParams.(maxIncomingStreams|disableStatelessReset)",
            "streamSettings.sockopt.(tproxy|acceptProxyProtocol|v6only|trustedXForwardedFor)",
        ),
        "set by the app" to listOf(
            "tag", "protocol", "streamSettings.sockopt.dialerProxy", "streamSettings.hysteriaSettings.version",
            "streamSettings.(address|port)",
        ),
        "other spelling of something in the editor" to listOf(
            "settings.vnext.*", "streamSettings.method", "streamSettings.(tcp|splithttp)Settings.*",
            "streamSettings.realitySettings.password", "streamSettings.xhttpSettings.extra",
            "streamSettings.finalmask.(tcp|udp).sudoku.(custom_table|custom_tables|padding_min|padding_max)",
        ),
        "too rare, so our core does not have it" to listOf(
            "streamSettings.xdriveSettings.*", "streamSettings.finalmask.tcp.xmc.*", "streamSettings.finalmask.udp.(xdns|xicmp|turn|realm).*",
            "streamSettings.finalmask.udp.noise.script", "streamSettings.xhttpSettings.h2Params.*",
        ),
        "removed by Xray or without effect" to listOf(
            "mux", "proxySettings", "settings.(seed|email)", "streamSettings.tlsSettings.allowInsecure", "streamSettings.kcpSettings.(header|seed)",
        ),
        "writes secrets or noise to the log" to listOf(
            "streamSettings.(tls|reality)Settings.masterKeyLog", "streamSettings.finalmask.quicParams.debug",
        ),
        "turns the phone into a server for others" to listOf("settings.reverse.*"),
        "only for the MASQUE protocol" to listOf("streamSettings.masqueSettings.*"),
    ).values.flatten().map { Regex(it.replace(".", "\\.").replace("\\.*", ".*")) }

    /**
     * When Xray gains an option, it has to be added to the editor or to [leftOut]. The daily update does
     * not wait for that. It only writes down what there is to do.
     */
    @Test
    fun `every option has a field or a reason not to have one`() {
        val missing = upstream.filterNot { path ->
            path in editor || editor.keys.any { it.startsWith("$path.") } || whole.any { path.startsWith("$it.") } || leftOut.any { it.matches(path) }
        }
        val needless = leftOut.filter { reason -> upstream.none(reason::matches) }
        val open = missing.map { "New in Xray: $it" } + needless.map { "No longer in Xray: $it" }
        assertSameAsFile("src/test/resources/xray-fields-open.txt", open.joinToString("") { it + "\n" })
    }

    @Test
    fun `every field is an option of Xray`() {
        val unknown = editor.keys.filterNot { path ->
            // Only our core has these.
            path.startsWith("streamSettings.finalmask.udp.fakequic.") || path.startsWith("streamSettings.finalmask.tcp.fakehello.") ||
            // Xray has tsudoku instead since v26.12.31, but many servers are older.
            path.startsWith("streamSettings.finalmask.udp.sudoku.") || path.startsWith("streamSettings.finalmask.tcp.sudoku.") ||
            path in upstream || upstream.any { path.startsWith("$it.") } || (path in whole && upstream.any { it.startsWith("$path.") })
        }
        assertEquals(emptyList<String>(), unknown)
    }

    private fun flatten(value: JsonObject, base: String): Set<String> = value.flatMapTo(mutableSetOf()) { (key, item) ->
        when (item) {
            is JsonObject -> flatten(item, "$base$key.")
            is JsonPrimitive -> setOf(base + key)
            else -> error("unexpected $item")
        }
    }

    private fun paths(field: Field, base: String): List<Pair<String, Kind>> = when (val kind = field.kind) {
        is Kind.Records -> kind.fields.flatMap { paths(it, "$base${field.path}.") }
        is Kind.Layers -> kind.types.flatMap { layer -> layer.fields.flatMap { paths(it, "$base${field.path}.${layer.type}.") } }
        else -> listOf(base + field.path to kind)
    }
}
