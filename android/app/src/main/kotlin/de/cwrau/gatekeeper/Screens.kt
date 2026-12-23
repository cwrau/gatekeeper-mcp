package de.cwrau.gatekeeper

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.view.inputmethod.InputMethodManager
import android.widget.ScrollView
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent

object Screens {
    fun toStatus(scroll: ScrollView) {
        scroll.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(scroll.windowToken, 0)
        scroll.scrollTo(0, 0)
    }

    fun openPage(a: Activity, url: String): String? {
        val u = Uri.parse(url)
        if (u.scheme != "https") return a.getString(R.string.not_https)
        val tab = CustomTabsIntent.Builder().setShowTitle(true).build()
        val pkg = CustomTabsClient.getPackageName(a, null)
        return try {
            if (pkg != null) {
                tab.intent.setPackage(pkg)
                tab.launchUrl(a, u)
            } else {
                a.startActivity(Intent(Intent.ACTION_VIEW, u))
            }
            null
        } catch (_: ActivityNotFoundException) {
            a.getString(R.string.no_browser)
        }
    }
}
