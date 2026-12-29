package de.cwrau.gatekeeper.api

import de.cwrau.gatekeeper.sign.Visible
import org.json.JSONObject
import java.net.URI
import java.net.URISyntaxException

data class AoeSession(val id: String, val title: String, val url: String?) {
    val name: String get() = title.ifEmpty { id }
    val label: String get() = if (title.isEmpty()) id else "\u2068$title\u2069 ($id)"

    companion object {
        private val ID = Regex("^[0-9a-f]{16}$")

        fun parse(parent: JSONObject): AoeSession? {
            val o = parent.optJSONObject("aoe_session") ?: return null
            val id = o.optString("id", "")
            if (!ID.matches(id)) return null
            return AoeSession(id, Visible.text(o.optString("title", ""), keepNewlines = false), page(o.optString("url", ""), id))
        }

        private fun page(url: String, id: String): String? {
            val u = try {
                URI(url)
            } catch (_: URISyntaxException) {
                return null
            }
            val ok = u.scheme == "https" && !u.host.isNullOrEmpty() && u.rawUserInfo == null &&
                u.rawPath == "/session/$id" && u.rawQuery == null && u.rawFragment == null
            return if (ok) url else null
        }
    }
}
