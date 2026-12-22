package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SubscriptionsTest {
    private val subscription = Subscription("s", "", "https://sub.example.com/abc?x=1")

    private fun Subscription.with(vararg headers: Pair<String, String>) = with { name -> headers.toMap()[name] }

    @Test
    fun `web addresses are told from other texts`() {
        assertEquals("https://a.example.com/x?token=1#Name", webAddress(" https://a.example.com/x?token=1#Name\n"))
        for (text in listOf("vless://a@b:1", "see https://a.example.com", "https://", "a.example.com", "", "https://a b")) assertNull(text, webAddress(text))
    }

    @Test
    fun `the provider tells what is left`() {
        val told = subscription.with("Subscription-Userinfo" to "upload=100; download=200; total=1000; expire=1798000000")
        assertEquals(subscription.copy(name = "sub.example.com", used = 300, total = 1000, ends = 1798000000000), told)
        val endless = subscription.with("Subscription-Userinfo" to "upload=1.5E3;download=;total=0;expire=0")
        assertEquals(subscription.copy(name = "sub.example.com", used = 1500), endless)
    }

    @Test
    fun `it has the best name there is`() {
        assertEquals("Hà Nội", subscription.with("Profile-Title" to "base64:SMOgIE7hu5lp").name)
        assertEquals("Plain", subscription.with("Profile-Title" to "Plain", "Content-Disposition" to "attachment; filename=x.txt").name)
        assertEquals("Hà Nội", subscription.with("Content-Disposition" to "attachment; filename=\"x.txt\"; filename*=UTF-8''H%C3%A0%20N%E1%BB%99i.txt").name)
        assertEquals("x", subscription.with("Content-Disposition" to "attachment; filename=\"x.txt\"").name)
        assertEquals("Mine", subscription.copy(url = subscription.url + "#Mine").with().name)
        assertEquals("Own", subscription.copy(name = "Own").with("Profile-Title" to "Plain").name)
    }
}
