package de.cwrau.gatekeeper.api

import de.cwrau.gatekeeper.sign.Visible
import org.json.JSONArray

data class Fact(val key: String, val value: String)

data class ApprovalItem(
    val id: String,
    val tool: String,
    val session: String,
    val sessionLabel: String,
    val rule: String,
    val tier: Int,
    val requestedAt: String,
    val expiresAt: String,
    val facts: List<Fact>,
    val hash: String,
    val aoe: AoeSession? = null,
    val remember: Offer? = null,
) {
    val sessionName: String get() = aoe?.name ?: Visible.text(sessionLabel.ifEmpty { session }, keepNewlines = false)
}

data class ActionItem(val id: String, val kind: String, val summary: String, val expiresAt: String)

object Approvals {
    val ID = Regex("^[0-9a-f]{12}$")
    private val HASH = Regex("^[0-9a-f]{64}$")

    fun parse(a: JSONArray?): List<ApprovalItem> {
        if (a == null) return emptyList()
        return (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            val fs = o.getJSONArray("facts")
            val item = ApprovalItem(
                id = o.getString("id"),
                tool = o.getString("tool"),
                session = o.getString("session"),
                sessionLabel = o.optString("session_label", ""),
                rule = o.optString("rule", ""),
                tier = o.getInt("tier"),
                requestedAt = o.getString("requested_at"),
                expiresAt = o.getString("expires_at"),
                facts = (0 until fs.length()).map { fs.getJSONObject(it).let { f -> Fact(f.getString("key"), f.getString("value")) } },
                hash = o.getString("hash"),
                aoe = AoeSession.parse(o),
                remember = Remember.parseOffer(o.optJSONObject("remember")),
            )
            require(ID.matches(item.id) && HASH.matches(item.hash)) { "invalid approval" }
            item
        }
    }

    fun parseActions(a: JSONArray?): List<ActionItem> {
        if (a == null) return emptyList()
        return (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            val item = ActionItem(o.getString("id"), o.getString("kind"), o.getString("summary"), o.getString("expires_at"))
            require(ID.matches(item.id)) { "invalid action" }
            item
        }
    }

    fun actionUrl(origin: String, id: String): String {
        require(ID.matches(id)) { "invalid action" }
        return origin.trimEnd('/') + "/act/" + id
    }
}
