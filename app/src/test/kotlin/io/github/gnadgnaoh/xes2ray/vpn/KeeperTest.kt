package io.github.gnadgnaoh.xes2ray.vpn

import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.proxy.FakeDaemon
import io.github.gnadgnaoh.xes2ray.proxy.Refusal
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KeeperTest {
    private val daemon = FakeDaemon()
    private val network = MutableStateFlow<JsonObject?>(null)
    private val states = CopyOnWriteArrayList<Status.State>()
    private val complaints = CopyOnWriteArrayList<String>()
    private val excuses = CopyOnWriteArrayList<String>()
    private var plan: JsonObject? = json("id" to "1", "name" to "a")

    /** Calls the keeper once, and gives the work to [action]. */
    private fun test(goOn: Boolean, recent: Long = 0, short: Long = 0, action: suspend (Keeper, Job) -> Unit) = runBlocking {
        val keeper = Keeper(
            daemon::call, network.filterNotNull(), { plan ?: throw Refusal("no server") },
            { states += it.state }, { complaints += it }, { excuses += it }, recent, short,
        )
        keeper.call(goOn)
        withTimeout(10_000) {
            val work = launch { keeper.run() }
            action(keeper, work)
            work.cancel()
        }
    }

    private suspend fun until(holds: () -> Boolean) {
        while (!holds()) delay(5)
    }

    @Test
    fun `it goes on with what the user wants`() = test(goOn = true) { _, _ ->
        until { states == listOf(Status.State.On) }
        network.value = json("interface" to "wlan0")
        until { daemon.asked == listOf("start", "network") }
    }

    @Test
    fun `the screens tell the daemon what to do`() = test(goOn = false) { keeper, _ ->
        network.value = json("interface" to "wlan0")
        until { daemon.asked == listOf("network") }
        delay(50)
        assertEquals(1, daemon.asked.size)
        // Then Android wants it to be on, too.
        keeper.call(goOn = true)
        until { states == listOf(Status.State.On) }
    }

    @Test
    fun `after a crash it goes on`() = test(goOn = true) { _, _ ->
        network.value = json("interface" to "wlan0")
        until { states.size == 1 && daemon.asked.size == 2 }
        daemon.end()
        until { states == listOf(Status.State.On, Status.State.Off, Status.State.On) && daemon.asked.size == 4 }
        assertEquals(2, daemon.calls)
        assertTrue(complaints.isEmpty())
    }

    @Test
    fun `it gives up if there is one crash after the other`() = test(goOn = true, short = 5_000) { _, work ->
        until { states.size == 1 }
        daemon.end()
        work.join()
        assertEquals(Status.State.Off, states.last())
        assertEquals(1, complaints.size)
    }

    @Test
    fun `it ends when nobody needs the daemon`() = test(goOn = false) { _, work ->
        until { daemon.open == 1 }
        delay(20)
        daemon.end()
        work.join()
        assertEquals(1, daemon.calls)
        assertTrue(states.isEmpty() && complaints.isEmpty() && excuses.isEmpty())
    }

    @Test
    fun `somebody may call while the daemon ends`() = test(goOn = false, recent = 300) { keeper, work ->
        until { daemon.open == 1 }
        delay(400)
        keeper.call(goOn = false)
        daemon.end()
        until { daemon.calls == 2 }
        delay(400)
        daemon.end()
        work.join()
        assertEquals(2, daemon.calls)
    }

    @Test
    fun `it tells why there is no daemon`() = test(goOn = true) { _, work ->
        daemon.failure = "failure"
        work.join()
        assertEquals(listOf("cannot start"), excuses)
    }

    @Test
    fun `there may be nothing to go on with`() {
        plan = null
        test(goOn = true) { _, _ ->
            until { complaints == listOf("no server") }
            assertTrue(daemon.asked.isEmpty())
        }
    }
}
