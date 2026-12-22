package io.github.gnadgnaoh.xes2ray.data

import io.github.gnadgnaoh.xes2ray.core.Text

/** Something the user should know. With [details] it stays until it has been read. */
class News(val text: Text, val details: List<Text> = emptyList(), val undo: (() -> Unit)? = null)
