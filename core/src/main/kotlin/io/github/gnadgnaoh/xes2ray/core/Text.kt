package io.github.gnadgnaoh.xes2ray.core

import kotlinx.serialization.Serializable

/** A short text in both languages of the app. */
@Serializable
data class Text(val en: String, val vi: String) {
    fun get(vietnamese: Boolean): String = if (vietnamese) vi else en
}
