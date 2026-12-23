package io.github.gnadgnaoh.xes2ray.proxy

import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class PartnersTest {
    @Test
    fun `a child tells why it has ended`() {
        val child = ChildProgram(listOf("sh", "-c", "echo no root >&2; exit 1"))
        assertEquals(-1, child.input.read())
        assertEquals("no root", child.lastWords)
        assertEquals("it has ended with the code 7", ChildProgram(listOf("sh", "-c", "exit 7")).lastWords)
    }

    @Test
    fun `a child may end before it has read everything`() {
        val crash = CountDownLatch(1)
        val usual = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, _ -> crash.countDown() }
        try {
            val child = ChildProgram(listOf("true"))
            assertEquals(-1, child.input.read())
            child.lastWords
            // What could not be sent stays there, and closing tries it again.
            assertThrows(IOException::class.java) {
                child.output.write(1)
                child.output.flush()
            }
            child.close()
            assertFalse(crash.await(300, TimeUnit.MILLISECONDS))
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(usual)
        }
    }
}
