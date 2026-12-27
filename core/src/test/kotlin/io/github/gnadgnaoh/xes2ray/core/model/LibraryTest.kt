package io.github.gnadgnaoh.xes2ray.core.model

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.Imported
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LibraryTest {
    private fun found(vararg servers: Pair<String, Int>): List<Imported> =
        servers.map { (name, port) -> VlessLink.read("vless://$ID@a.example.com:$port?type=ws&security=tls#$name") }

    private val Library.names get() = servers.map { it.name }

    private fun Library.id(name: String) = servers.single { it.name == name }.id

    @Test
    fun `the first server is selected and none is there twice`() {
        val library = Library().plus(found("a" to 1, "b" to 2, "again" to 1)).plus(found("b" to 2, "c" to 3))
        assertEquals(listOf("a", "b", "c"), library.names)
        assertEquals("a", library.server?.name)
    }

    @Test
    fun `a changed server has to be tried again`() {
        val library = Library().plus(found("a" to 1)).let { it.copy(checks = mapOf(it.id("a") to Check(1, delay = 5))) }
        val server = library.servers.single()
        assertEquals(1, library.plus(server.copy(name = "x")).checks.size)
        assertEquals(0, library.plus(server.copy(outbound = found("a" to 2).single().outbound)).checks.size)
    }

    @Test
    fun `a server at home is nearby`() {
        fun at(host: String) = VlessLink.read("vless://$ID@$host:443?type=ws&security=tls#$host")
        val near = listOf("10.0.0.5", "100.64.0.1", "169.254.3.3", "172.31.0.1", "192.168.1.5", "[fe80::1]", "[fd12:3456::1]", "nas.local", "box.LAN")
        val far = listOf("8.8.8.8", "100.128.0.1", "172.32.0.1", "192.167.1.5", "[2001:db8::1]", "[fc::1]", "local.example.com", "lan")
        for (host in near + far) {
            val library = Library().plus(listOf(at(host)))
            assertEquals(host, host in near, library.isNearby(library.servers.single()))
        }
        // Only the one that is reached first counts.
        val library = Library().plus(listOf(at("192.168.1.5"), at("a.example.com")))
        val (home, other) = library.servers
        for ((server, via, expected) in listOf(Triple(other, home, true), Triple(home, other, false))) {
            val chained = server.copy(via = via.id)
            assertEquals(expected, library.plus(chained).isNearby(chained))
        }
        // One that goes round in a circle has no end.
        val circle = library.plus(home.copy(via = other.id)).plus(other.copy(via = home.id))
        circle.isNearby(circle.servers.first())
    }

    @Test
    fun `a backup has everything but what belongs to one phone`() {
        val before = Library().plus(found("a" to 1, "b" to 2)).let {
            it.copy(selected = it.id("b"), checks = mapOf(it.id("a") to Check(1)), on = true, rooted = true, settings = Settings(directWifi = setOf("home")))
        }
        assertEquals(before.copy(checks = emptyMap(), on = false, rooted = false), Library().withBackup(before.toBackup()))
        assertEquals(before.copy(checks = emptyMap()), before.withBackup(before.toBackup()))
        for (text in listOf("", "{}", "[]", AppJson.encodeToString(before))) assertNull(Library().withBackup(text))
    }

    @Test
    fun `a neighbour takes the place of a deleted server`() {
        val library = Library().plus(found("a" to 1, "b" to 2, "c" to 3)).let { it.copy(selected = it.id("b")) }
        val chained = library.plus(library.servers[2].copy(via = library.id("b")))
        val left = chained.minus(setOf(library.id("b")))
        assertEquals("c", left.server?.name)
        assertNull(left.server?.via)
        assertEquals("a", left.minus(setOf(left.id("c"))).server?.name)
        assertNull(left.minus(left.servers.map { it.id }.toSet()).selected)
    }

    @Test
    fun `servers of a subscription keep what the user has done`() {
        val subscription = Subscription("s", "Test", "https://example.com/s")
        val before = Library().plus(found("own" to 9)).plus(subscription, found("a" to 1, "b" to 2, "c" to 3))
            .let { it.copy(selected = it.id("b"), checks = it.servers.associate { server -> server.id to Check(1) }) }
        // One has a new port, one a new name, one is gone, and one is new.
        val after = before.plus(subscription.copy(updated = 5), found("A" to 1, "b" to 22, "d" to 4))
        assertEquals(listOf("own", "A", "b", "d"), after.names)
        assertEquals(before.id("a"), after.id("A"))
        assertEquals(before.id("b"), after.id("b"))
        assertEquals("b", after.server?.name)
        assertEquals(5L, after.subscriptions.single().updated)
        assertFalse(before.id("c") in after.checks)

        val without = after.minus(after.subscriptions.single())
        assertEquals(listOf("own"), without.names)
        assertEquals("own", without.server?.name)
        assertTrue(without.subscriptions.isEmpty())
    }

    @Test
    fun `others stand in for the server in use`() {
        val all = Library().plus(found("a" to 1, "b" to 2, "c" to 3, "d" to 4)).run { copy(selected = id("b")) }
        fun Library.team() = standIns.map { it.name }
        assertTrue(all.team().isEmpty())
        val wanted = all.copy(settings = Settings(standIns = true))
        assertEquals(listOf("a", "c", "d"), wanted.team())
        // One has failed here, one cannot work, and one costs money.
        val failed = Check(1, problem = Text("It does not work", "Không chạy"))
        assertEquals(listOf("c", "d", "a"), wanted.copy(checks = mapOf(all.id("a") to failed)).team())
        fun Library.with(name: String, change: (Server) -> Server) = copy(servers = servers.map { if (it.name == name) change(it) else it })
        assertEquals(listOf("a", "d"), wanted.with("c") { it.copy(outbound = json("protocol" to "vless")) }.team())
        assertEquals(listOf("a", "c"), wanted.with("d") { it.copy(standsIn = false) }.team())
        // There is no end of servers in some subscriptions.
        val many = wanted.plus(Subscription("s", "Test", "https://example.com/s"), found(*Array(30) { "s$it" to 100 + it }))
        assertEquals(listOf("a", "c", "d", "s0", "s1", "s2", "s3", "s4"), many.team())
    }

    @Test
    fun `a plan holds for all servers that may be in use`() {
        val library = Library(settings = Settings(standIns = true)).plus(found("a" to 1, "b" to 2))
        fun ipv6(vararg reach: Boolean?) = Plan.of(
            library.copy(checks = library.servers.zip(reach.toList()) { server, has -> server.id to Check(1, delay = 5, ipv6 = has) }.toMap()),
        )!!.ipv6
        assertTrue(ipv6(true, true))
        assertFalse(ipv6(true, false))
        assertFalse(ipv6(true, null))
        fun strategy(plan: Plan?) = plan!!.config.obj("routing")!!.getValue("balancers").jsonArray.single().jsonObject.text("strategy.type")
        val plan = Plan.of(library)
        val tags = plan!!.config.getValue("outbounds").jsonArray.map { it.jsonObject.text("tag") }
        assertEquals(listOf("px-${library.id("a")}", "px-${library.id("b")}"), tags.take(2))
        assertEquals("failover", strategy(plan))
        assertNull(strategy(Plan.of(library.copy(settings = Settings()))))
    }

    @Test
    fun `settings of older versions can be read`() {
        val old = """{"mode":"tun2socks","core":"xray","standIns":true}"""
        assertEquals(Settings(Mode.Tun, standIns = true), AppJson.decodeFromString<Settings>(old))
    }

    @Test
    fun `it can be stored`() {
        val library = Library().plus(found("a" to 1)).copy(settings = Settings(mode = Mode.Bpf2socks))
        assertEquals(library, AppJson.decodeFromString<Library>(AppJson.encodeToString(library)))
        assertEquals(Plan.of(library), Plan.of(library.copy()))
        assertNull(Plan.of(Library()))
    }
}
