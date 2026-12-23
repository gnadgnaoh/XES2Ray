package io.github.gnadgnaoh.xes2ray.core.model

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.link.ID
import io.github.gnadgnaoh.xes2ray.core.link.Imported
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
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
    fun `it can be stored`() {
        val library = Library().plus(found("a" to 1)).copy(settings = Settings(mode = Mode.Bpf2socks))
        assertEquals(library, AppJson.decodeFromString<Library>(AppJson.encodeToString(library)))
        assertEquals(Plan.of(library), Plan.of(library.copy()))
        assertNull(Plan.of(Library()))
    }
}
