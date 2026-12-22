package io.github.gnadgnaoh.xes2ray.core

import java.io.File
import org.junit.Assert.assertEquals

/** Compares [text] with the file at [path], seen from the directory of this module. UPDATE=1 writes it anew. */
fun assertSameAsFile(path: String, text: String) {
    val file = File(path)
    if (System.getenv("UPDATE") == "1") file.writeText(text)
    assertEquals("Run the test with UPDATE=1 if this is right: $path", text, if (file.exists()) file.readText() else "")
}
