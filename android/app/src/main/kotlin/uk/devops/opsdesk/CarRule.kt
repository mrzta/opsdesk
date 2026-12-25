package uk.devops.opsdesk

import android.content.Context
import android.content.pm.PackageManager

/**
 * Android Auto looks for the car on the network the phone is on, and stops working inside a VPN. So its app stays outside.
 * Only what is given to WireGuard changes; the saved settings stay as the server made them.
 */
object CarRule {
    const val PACKAGE = "com.google.android.projection.gearhead"

    /** Settings that name the only apps inside the VPN leave Android Auto out already, and can't have both lists. */
    fun applies(settings: String): Boolean =
        settings.lineSequence().none { it.substringBefore('#').substringBefore('=').trim().equals("IncludedApplications", ignoreCase = true) }

    fun outside(settings: String): String {
        if (!applies(settings)) return settings
        val lines = settings.lines()
        val at = lines.indexOfFirst { it.substringBefore('#').trim().equals("[Interface]", ignoreCase = true) }
        if (at < 0) return settings
        return (lines.take(at + 1) + "ExcludedApplications = $PACKAGE" + lines.drop(at + 1)).joinToString("\n")
    }

    /** WireGuard refuses to start with an app that is not on the phone. */
    fun installed(context: Context): Boolean = try {
        context.packageManager.getPackageInfo(PACKAGE, 0)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }
}
