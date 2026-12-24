package io.github.gnadgnaoh.xes2ray.proxy

import io.github.gnadgnaoh.xes2ray.core.daemon.Plan
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.data.Store
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyTest {
    private val directory = kotlin.io.path.createTempDirectory("proxy").toFile()
    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val store = Store(directory, scope)
    private val daemon = FakeDaemon()
    private val vpn = FakeDaemon()
    private var privateDns = false
    private val proxy = Proxy(store, scope, { Plan.of(it, privateDns) }, calm = 40, linger = 100, patience = 300) { mode, start -> if (mode.needsRoot) daemon.call() else vpn.find(start) }

    @After
    fun stop() {
        scope.cancel()
        main.close()
        directory.deleteRecursively()
    }

    private fun test(action: suspend () -> Unit) = runBlocking {
        withTimeout(10_000) {
            store.loaded()
            withContext(main) {
                store.change { it.plus(listOf("a", "b").map { name -> VlessLink.read("vless://$ID@$name.example.com:443?security=tls#$name") }) }
                action()
            }
        }
    }

    private suspend fun until(holds: (ProxyState) -> Boolean) = proxy.state.first(holds)

    private suspend fun switchOn() {
        proxy.enter()
        proxy.switch(true)
        until { it.isOn && it.wanted == null }
    }

    @Test
    fun `changes also go by what this phone has`() = test {
        switchOn()
        privateDns = true
        store.change { it.copy(settings = it.settings.copy(hotspot = !it.settings.hotspot)) }
        val wanted = Plan.of(store.loaded(), privateDns = true)?.id
        assertTrue(wanted != Plan.of(store.loaded())?.id)
        until { it.status?.plan == wanted }
    }

    @Test
    fun `nobody is asked for root before the user wants the proxy`() = test {
        proxy.enter()
        delay(100)
        assertEquals(0, daemon.calls)
        proxy.switch(true)
        until { it.root == Root.Asking && it.wanted == true }
        until { it.isOn && it.wanted == null }
        assertEquals("a", proxy.state.value.status?.name)
        assertTrue(store.loaded().rooted && store.loaded().on)
        proxy.switch(false)
        until { !it.isOn && it.wanted == null }
        assertFalse(store.loaded().on)
        assertEquals(listOf("start", "stop"), daemon.asked)
    }

    @Test
    fun `changes reach the daemon once`() = test {
        switchOn()
        store.change { it.copy(selected = it.servers.last().id) }
        until { it.status?.name == "b" }
        // This says nothing about how it should work.
        store.change { it.copy(checks = emptyMap(), servers = it.servers.map { server -> server.copy(note = "x") }) }
        delay(150)
        assertEquals(listOf("start", "start"), daemon.asked)
        store.change { Library(rooted = true) }
        until { !it.isOn }
    }

    @Test
    fun `the last plan goes on if the daemon refuses another one`() = test {
        switchOn()
        daemon.refuses = "b"
        store.change { it.copy(selected = it.servers.last().id) }
        assertEquals("no b", until { it.problem != null }.problem)
        assertEquals("a", proxy.state.value.status?.name)
        delay(150)
        assertEquals(listOf("start", "start"), daemon.asked)
        store.change { it.copy(selected = it.servers.first().id) }
        until { it.problem == null }
        assertEquals(2, daemon.asked.size)
    }

    @Test
    fun `a mode that the kernel cannot do is replaced`() = test {
        daemon.impossible = setOf("tproxy", "redirect")
        switchOn()
        assertEquals(Mode.Tproxy, proxy.state.value.replaced?.mode)
        assertEquals(Mode.Tun, store.loaded().settings.mode)
        delay(150)
        assertEquals(listOf("start", "start", "start"), daemon.asked)

        // Whoever picks one while the proxy is on keeps the one that works.
        store.change { it.copy(settings = it.settings.copy(mode = Mode.Redirect)) }
        until { it.problem != null }
        assertTrue(proxy.state.value.isOn)
        proxy.switch(false)
        until { !it.isOn && it.wanted == null }

        daemon.impossible += "tun"
        proxy.switch(true)
        val problem = until { it.problem != null && it.wanted == null }.problem!!
        assertTrue(kernelLacks(problem))
        assertEquals(Mode.Redirect, store.loaded().settings.mode)
    }

    @Test
    fun `it tells why there is no root`() = test {
        daemon.failure = "none"
        proxy.switch(true)
        until { it.root == Root.Missing && it.wanted == null }
        daemon.failure = "denied"
        proxy.switch(true)
        assertEquals("Permission denied", until { it.root == Root.Denied && it.wanted == null }.problem)
        daemon.failure = "failure"
        proxy.switch(true)
        assertEquals("cannot start", until { it.root == Root.Granted && it.wanted == null }.problem)
        assertFalse(store.loaded().rooted)
        daemon.failure = null
        proxy.switch(true)
        assertNull(until { it.isOn && it.wanted == null }.problem)
    }

    @Test
    fun `the conversation ends when nobody looks`() = test {
        switchOn()
        proxy.leave()
        delay(30)
        proxy.enter()
        delay(150)
        assertEquals(1, daemon.open)
        proxy.leave()
        while (daemon.open > 0) delay(10)
        proxy.enter()
        while (daemon.open == 0) delay(10)
        assertEquals(listOf("start"), daemon.asked)
        assertEquals(2, daemon.calls)
    }

    @Test
    fun `it calls again if the daemon goes away`() = test {
        switchOn()
        delay(150)
        daemon.hangUp()
        while (daemon.calls < 2) delay(10)
        until { it.isOn }
        // But not without end.
        daemon.hangUp()
        delay(200)
        assertEquals(2, daemon.calls)
    }

    @Test
    fun `traffic and log are followed`() = test {
        switchOn()
        assertEquals(5L, proxy.traffic.first().down)
        assertEquals(listOf("old\n", "new log\n"), proxy.log(ofCore = false).take(2).toList())
        assertEquals(listOf("old core\n", "new core\n"), proxy.log(ofCore = true).take(2).toList())
        while (daemon.asked.count { it == "log" } < 2) delay(10)
    }

    private fun useVpn() = store.change { it.copy(settings = it.settings.copy(mode = Mode.Vpn)) }

    @Test
    fun `a VPN needs no root`() = test {
        useVpn()
        proxy.enter()
        assertFalse(until { it.status != null }.isOn)
        assertEquals(0, vpn.calls)
        proxy.switch(true)
        until { it.isOn && it.wanted == null }
        assertEquals(Root.Unknown, proxy.state.value.root)
        assertTrue(store.loaded().on && !store.loaded().rooted)
        assertEquals(0, daemon.calls)
        assertEquals(listOf("start"), vpn.asked)
        // Without its daemon there is no VPN any more.
        vpn.end()
        assertFalse(until { !it.isOn }.shows(remembered = true))
        store.library.first { it?.on == false }
        proxy.switch(false)
        delay(100)
        assertNull(proxy.state.value.problem)
        assertEquals(listOf("start"), vpn.asked)
    }

    @Test
    fun `a VPN may come back after a crash`() = test {
        useVpn()
        switchOn()
        val notes = CopyOnWriteArrayList<Boolean>()
        val notebook = scope.launch { store.library.collect { notes += it!!.on } }
        delay(150)
        vpn.end()
        until { !it.isOn }
        // The service has started a new daemon, which does not know yet what it has to do.
        vpn.runs = true
        while (vpn.open == 0) delay(10)
        delay(50)
        assertFalse(proxy.state.value.isOn)
        vpn.goOn()
        until { it.isOn }
        delay(400)
        assertEquals(listOf(true), notes.distinct())

        // If the user wants it to be off, there is nothing to wait for.
        proxy.switch(false)
        until { !it.isOn && it.wanted == null }
        assertFalse(store.loaded().on)
        notebook.cancel()
    }

    @Test
    fun `whoever looks waits until it is clear whether the VPN comes back`() = test {
        useVpn()
        store.change { it.copy(on = true) }
        proxy.look()
        assertFalse(store.loaded().on)
        // This time there is nothing to find out.
        val began = System.nanoTime()
        proxy.look()
        assertTrue(System.nanoTime() - began < 200_000_000)
    }

    @Test
    fun `the daemon of a VPN may be about to end`() = test {
        useVpn()
        vpn.hurry = 1
        proxy.switch(true)
        until { it.isOn && it.wanted == null }
        proxy.switch(false)
        until { !it.isOn && it.wanted == null }
        while (vpn.open > 0) delay(10)
        vpn.hurry = 2
        proxy.switch(true)
        assertFalse(until { it.problem != null }.isOn)
    }

    @Test
    fun `the proxy moves between root and VPN`() = test {
        switchOn()
        proxy.use(Mode.Bpf2socks)
        while (daemon.asked.size < 2) delay(10)
        proxy.use(Mode.Vpn)
        while (vpn.asked.isEmpty()) delay(10)
        until { it.isOn && it.wanted == null }
        assertEquals(listOf("start", "start", "stop"), daemon.asked)
        assertEquals(Mode.Vpn, store.loaded().settings.mode)
        proxy.use(Mode.Tproxy)
        while (daemon.asked.size < 4) delay(10)
        until { it.isOn && it.wanted == null }
        assertEquals(listOf("start", "stop"), vpn.asked)
        proxy.switch(false)
        until { !it.isOn && it.wanted == null }
        // What was off stays off, unless the user asks for it.
        proxy.use(Mode.Vpn)
        while (store.loaded().settings.mode != Mode.Vpn) delay(10)
        delay(100)
        assertEquals(2, vpn.asked.size)
        proxy.use(Mode.Tproxy)
        proxy.use(Mode.Vpn, on = true)
        while (vpn.asked.size < 3) delay(10)
        until { it.isOn && it.wanted == null }
    }

    @Test
    fun `the mode stays if the proxy cannot stop`() = test {
        switchOn()
        daemon.refusesToStop = true
        proxy.use(Mode.Vpn)
        assertEquals("not now", until { it.problem != null }.problem)
        delay(100)
        assertTrue(proxy.state.value.isOn)
        assertEquals(Mode.Tproxy, store.loaded().settings.mode)
        assertEquals(0, vpn.calls)
    }

    private companion object {
        const val ID = "00000000-0000-4000-8000-000000000001"
    }
}
