package de.cwrau.gatekeeper

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.text.SpannableString
import android.text.Spanned
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.view.View
import android.widget.TextView
import android.widget.Toast
import de.cwrau.gatekeeper.api.AoeSession

object SessionLink {
    fun view(a: Activity, s: AoeSession): TextView = TextView(a).apply {
        val pad = (12 * resources.displayMetrics.density).toInt()
        setPadding(0, pad, 0, pad)
        val prefix = a.getString(R.string.aoe_session) + " "
        val url = s.url
        if (url == null) {
            text = prefix + s.label
            return@apply
        }
        text = SpannableString(prefix + s.label).apply {
            setSpan(
                object : ClickableSpan() {
                    override fun onClick(widget: View) = open(a, url)
                },
                prefix.length, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
        }
        movementMethod = LinkMovementMethod.getInstance()
    }

    private fun open(a: Activity, url: String) {
        try {
            a.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(a, a.getString(R.string.no_browser), Toast.LENGTH_LONG).show()
        }
    }
}
