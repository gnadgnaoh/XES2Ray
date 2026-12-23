package io.github.gnadgnaoh.xes2ray.system

import android.util.Log

/**
 * Writes down what the app does. Android keeps that for a while, and it is a part of the [report][writeReport].
 * It is little compared to what xes2rayd has to tell, so there are no levels.
 */
fun note(text: String, problem: Throwable? = null) {
    // Some phones throw away what is less important than this.
    if (problem == null) Log.i(TAG, text) else Log.w(TAG, text, problem)
}

private const val TAG = "XES2Ray"
