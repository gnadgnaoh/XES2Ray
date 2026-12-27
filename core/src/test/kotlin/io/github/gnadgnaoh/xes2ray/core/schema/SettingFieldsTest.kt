package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.realCore
import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.setting
import kotlinx.serialization.json.decodeFromJsonElement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingFieldsTest {
    private fun List<Field>.read(path: String, text: String) = single { it.path == path }.kind.read(text)

    private fun List<Field>.read(vararg texts: Pair<String, String>) =
        texts.fold(EmptyObject) { all, (path, text) -> all.setting(path, (read(path, text) as Parsed.Ok).value) }

    @Test
    fun `the cores accept what the app accepts`() {
        val rules = listOf(
            ruleFields.read("to" to "direct", "domains" to "vn\n*.example.com\nfull:a.example.org\nkeyword:shop\nregexp:^cdn\\d+\\.", "name" to "Shops"),
            ruleFields.read("to" to "block", "ips" to "203.0.113.7\n198.51.100.0/24\n2001:db8::/32", "ports" to "443,8000-9000", "network" to "udp"),
        )
        val dns = dnsFields.read(
            "remote" to "1.1.1.1\n2606:4700:4700::1111\ntcp://8.8.8.8\nudp://9.9.9.9:9953\nhttps://dns.example.com/dns-query",
            "direct" to "https://[2606:4700:4700::1111]/dns-query", "hosts" to "nas.example.com: 192.168.1.5\nwww.example.com: a.example.com",
        )
        val settings = Settings(dns = AppJson.decodeFromJsonElement<Dns>(dns), rules = rules.map { AppJson.decodeFromJsonElement<Rule>(it) })
        val server = Server("a", "A", VlessLink.read("vless://$ID@a.example.com:443?security=tls").outbound)
        val config = CoreConfig(settings, listOf(server), ipv6 = true).of(server)
        assertNull(realCore.complaint(config))
        assertTrue(""""domain":["domain:vn","domain:example.com","full:a.example.org","keyword:shop"""" in config.toString())
    }

    @Test
    fun `mistakes are noticed`() {
        val mistakes = json(
            "domains" to listOf("https://example.com", "exa mple.com", "domain:", "regexp:(", "geosite:cn", "example.com:443"),
            "ips" to listOf("203.0.113", "example.com", "geoip:vn", "10.0.0.0/33"),
            "ports" to listOf("0", "443-80", "https"),
        )
        for ((path, texts) in mistakes) for (text in strings(texts)) assertTrue(text, ruleFields.read(path, text) is Parsed.Bad)
        for (text in listOf("1.1.1", "tls://1.1.1.1", "https://", "https://1.1.1.1:99999/", "1.1.1.1:53")) assertTrue(text, dnsFields.read("remote", text) is Parsed.Bad)
        assertEquals("Must be a domain name or an IP address", (dnsFields.read("hosts", "a.example.com: http://b") as Parsed.Bad).why.en)
    }
}
