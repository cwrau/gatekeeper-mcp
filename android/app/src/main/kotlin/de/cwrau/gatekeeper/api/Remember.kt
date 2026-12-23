package de.cwrau.gatekeeper.api

import org.json.JSONArray
import org.json.JSONObject

data class OfferOption(val id: String, val label: String, val broad: Boolean)

data class OfferGroup(val id: String, val title: String, val options: List<OfferOption>, val default: String)

data class OfferArg(val name: String, val value: String)

data class Offer(val groups: List<OfferGroup>, val args: List<OfferArg>, val allow: Boolean, val hash: String) {
    fun defaults(approve: Boolean): Map<String, String> =
        groups.filter { approve || it.id != Remember.THEN }.filter { it.default.isNotEmpty() }.associate { it.id to it.default }
}

data class Choice(
    val approve: Boolean,
    val selected: Map<String, String>,
    val date: String = "",
    val fix: List<String> = emptyList(),
    val reason: String = "",
) {
    fun toJson(): JSONObject {
        val o = JSONObject().put("effect", if (approve) "allow" else "deny")
        for ((group, option) in selected) {
            if (group in Remember.GROUPS && (approve || group != Remember.THEN)) o.put(group, option)
        }
        if (date.isNotEmpty()) o.put("date", date)
        if (fix.isNotEmpty()) o.put("fix", JSONArray(fix))
        if (!approve && reason.isNotBlank()) o.put("reason", reason)
        return o
    }
}

data class Preview(val text: String, val broad: Boolean)

data class RuleItem(
    val id: String,
    val text: String,
    val effect: String,
    val broad: Boolean,
    val createdAt: String,
    val expiresAt: String,
    val lastUsedAt: String,
    val uses: Long,
    val inactive: String,
)

object Remember {
    const val THEN = "then"
    val GROUPS = setOf("who", "covers", "match", "where", "until", THEN)
    private val HASH = Regex("^[0-9a-f]{64}$")

    private fun <T> list(a: JSONArray?, f: (JSONObject) -> T): List<T> =
        if (a == null) emptyList() else (0 until a.length()).map { f(a.getJSONObject(it)) }

    fun parseOffer(o: JSONObject?): Offer? {
        if (o == null) return null
        val offer = Offer(
            groups = list(o.getJSONArray("groups")) { g ->
                OfferGroup(
                    g.getString("id"),
                    g.getString("title"),
                    list(g.getJSONArray("options")) { OfferOption(it.getString("id"), it.getString("label"), it.optBoolean("broad")) },
                    g.optString("default", ""),
                )
            },
            args = list(o.optJSONArray("args")) { OfferArg(it.getString("name"), it.getString("value")) },
            allow = o.getBoolean("allow"),
            hash = o.getString("hash"),
        )
        require(HASH.matches(offer.hash)) { "invalid offer" }
        return offer
    }

    fun parseRules(o: JSONObject): List<RuleItem> = list(o.getJSONArray("rules")) { r ->
        val item = RuleItem(
            id = r.getString("id"),
            text = r.getString("text"),
            effect = r.getString("effect"),
            broad = r.optBoolean("broad"),
            createdAt = r.getString("created_at"),
            expiresAt = r.optString("expires_at", ""),
            lastUsedAt = r.optString("last_used_at", ""),
            uses = r.getLong("uses"),
            inactive = r.optString("inactive", ""),
        )
        require(Approvals.ID.matches(item.id)) { "invalid rule" }
        item
    }
}
