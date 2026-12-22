package io.github.gnadgnaoh.xes2ray.data

import android.Manifest
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import io.github.gnadgnaoh.xes2ray.BuildConfig
import java.text.Collator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** An app, or several that Linux cannot tell apart because they share a user id. */
class InstalledApp(
    val name: String,
    val packages: List<String>,
    /** Whether nobody would look for it, as it came with the phone and cannot be opened. */
    val hidden: Boolean,
    val info: ApplicationInfo,
)

/** All apps that may use the network, by name. This one is not among them, as it never uses the proxy. */
suspend fun installedApps(packages: PackageManager): List<InstalledApp> = withContext(Dispatchers.IO) {
    val open = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val visible = packages.queryIntentActivities(open, 0).map { it.activityInfo.packageName }.toSet()
    val names = compareBy(Collator.getInstance(), InstalledApp::name)
    installed(packages).filter { it.applicationInfo != null && it.packageName != BuildConfig.APPLICATION_ID }.groupBy { it.applicationInfo!!.uid }.values
        .filter { group -> group.any { Manifest.permission.INTERNET in it.requestedPermissions.orEmpty() } }
        .map { group ->
            val infos = group.map { it.applicationInfo!! }
            // The best known one stands for all.
            val main = infos.find { it.packageName == "android" } ?: infos.find { it.packageName in visible } ?: infos.first()
            InstalledApp(
                main.loadLabel(packages).toString(), infos.map { it.packageName }.sorted(),
                infos.none { it.packageName in visible } && main.flags and ApplicationInfo.FLAG_SYSTEM != 0, main,
            )
        }.sortedWith(names)
}

private fun installed(packages: PackageManager): List<PackageInfo> =
    if (Build.VERSION.SDK_INT >= 33) {
        packages.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
    } else {
        packages.getInstalledPackages(PackageManager.GET_PERMISSIONS)
    }
