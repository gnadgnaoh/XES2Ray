package io.github.gnadgnaoh.xes2ray.system

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/** Whether Android keeps the app itself out of the local network. From 17 on it asks the user about that. */
fun Context.isShutOut() =
    Build.VERSION.SDK_INT >= 37 && checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED
