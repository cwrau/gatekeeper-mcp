package de.cwrau.gatekeeper.api

import org.json.JSONObject

data class LoginItem(
    val id: String,
    val name: String,
    val server: String,
    val loginServer: String,
    val granted: List<String>,
    val requested: List<String>,
    val refreshable: Boolean,
    val expiresAt: String,
)

object Logins {
    val ID = Regex("^[0-9a-f]{32}$")

    private fun scopes(s: String): List<String> = s.split(' ').filter { it.isNotEmpty() }

    fun parse(o: JSONObject): List<LoginItem> {
        val a = o.getJSONArray("logins")
        return (0 until a.length()).map { i ->
            val l = a.getJSONObject(i)
            val item = LoginItem(
                id = l.getString("id"),
                name = l.getString("name"),
                server = l.getString("server"),
                loginServer = l.getString("login_server"),
                granted = scopes(l.getString("scope")),
                requested = scopes(l.getString("requested_scope")),
                refreshable = l.getBoolean("refreshable"),
                expiresAt = l.optString("expires_at", ""),
            )
            require(ID.matches(item.id)) { "invalid login" }
            item
        }
    }

    fun shorten(scopes: List<String>, max: Int): String =
        scopes.take(max).joinToString(" ") + if (scopes.size > max) " …" else ""
}
