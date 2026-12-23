package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.AoeSession
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

data class SigningItem(val id: String, val createdAt: String, val expiresAt: String, val repo: String, val waiting: Boolean)

data class FileChange(val path: String, val added: Int, val removed: Int, val binary: Boolean)

data class Changes(val files: List<FileChange>, val fileCount: Int, val added: Int, val removed: Int, val truncated: Boolean)

data class Parent(val sha: String?, val entry: Int?)

data class Entry(
    val tree: String,
    val parents: List<Parent>,
    val author: String,
    val message: String,
    val changes: Changes?,
    val kind: String = "",
    val objectId: String = "",
    val objectType: String = "",
    val tag: String = "",
) {
    val isTag: Boolean get() = kind == KIND_TAG

    companion object {
        const val KIND_TAG = "tag"
    }
}

data class CardKey(val fingerprint: String, val publicKey: ByteArray) {
    val fingerprintBytes: ByteArray get() = PgpSig.unhex(fingerprint)
}

data class Current(val index: Int, val payload: ByteArray)

data class SignView(
    val id: String,
    val expiresAt: String,
    val signedAt: Long,
    val repo: String,
    val session: String,
    val host: String,
    val keys: List<CardKey>,
    val start: Int,
    val entries: List<Entry>,
    val current: Current?,
    val accepted: Boolean,
    val signed: Int,
    val device: String,
    val aoe: AoeSession? = null,
    val cardNames: Map<String, String> = emptyMap(),
) {
    fun key(publicKey: ByteArray): CardKey? = keys.firstOrNull { it.publicKey.contentEquals(publicKey) }

    fun entry(index: Int): Entry? = entries.getOrNull(index - start)

    companion object {
        private val ID = Regex("^[0-9a-f]{12}$")
        private val FPR = Regex("^[0-9A-F]{40}$")

        fun parseItems(a: JSONArray?): List<SigningItem> {
            if (a == null) return emptyList()
            return (0 until a.length()).map {
                val o = a.getJSONObject(it)
                SigningItem(o.getString("id"), o.getString("created_at"), o.getString("expires_at"), o.optString("repo", ""), o.getBoolean("waiting"))
            }
        }

        private fun parseChanges(o: JSONObject?): Changes? {
            if (o == null) return null
            val files = o.getJSONArray("files")
            return Changes(
                (0 until files.length()).map {
                    val f = files.getJSONObject(it)
                    FileChange(f.getString("path"), f.getInt("added"), f.getInt("removed"), f.optBoolean("binary", false))
                },
                o.getInt("file_count"), o.getInt("added"), o.getInt("removed"), o.optBoolean("truncated", false),
            )
        }

        fun parseEntry(o: JSONObject): Entry {
            val ps = o.getJSONArray("parents")
            val parents = (0 until ps.length()).map {
                val p = ps.getJSONObject(it)
                Parent(if (p.has("sha")) p.getString("sha") else null, if (p.has("entry")) p.getInt("entry") else null)
            }
            val kind = o.optString("kind", "")
            require(kind == "" || kind == Entry.KIND_TAG) { "unknown kind of entry, update the app" }
            val objectId = o.optString("object", "")
            val objectType = o.optString("object_type", "")
            if (kind == Entry.KIND_TAG) require(Regex("^([0-9a-f]{40}|[0-9a-f]{64})\$").matches(objectId) && objectType in TagObject.TYPES) { "invalid tag entry" }
            return Entry(
                o.getString("tree"), parents, o.getString("author"), o.getString("message"), parseChanges(o.optJSONObject("changes")),
                kind, objectId, objectType, o.optString("tag", ""),
            )
        }

        fun parse(o: JSONObject): SignView {
            val id = o.getString("id")
            require(ID.matches(id)) { "invalid request id" }
            val ks = o.getJSONArray("keys")
            val keys = (0 until ks.length()).map {
                val k = ks.getJSONObject(it)
                val fpr = k.getString("fingerprint")
                val pub = Base64.getDecoder().decode(k.getString("public_key"))
                require(FPR.matches(fpr) && pub.size == 32) { "invalid card key" }
                CardKey(fpr, pub)
            }
            val es = o.getJSONArray("entries")
            val cur = o.optJSONObject("current")?.let { Current(it.getInt("index"), Base64.getDecoder().decode(it.getString("payload"))) }
            return SignView(
                id = id,
                expiresAt = o.getString("expires_at"),
                signedAt = o.getLong("signed_at"),
                repo = o.optString("repo", ""),
                session = o.optString("session", ""),
                host = o.optString("host", ""),
                keys = keys,
                start = o.getInt("start"),
                entries = (0 until es.length()).map { parseEntry(es.getJSONObject(it)) },
                current = cur,
                accepted = o.getBoolean("accepted"),
                signed = o.getInt("signed"),
                device = o.optString("device", ""),
                aoe = AoeSession.parse(o),
                cardNames = o.optJSONObject("card_names")?.let { n -> n.keys().asSequence().associateWith { n.optString(it, "") } } ?: emptyMap(),
            )
        }
    }
}

class Batch(private val start: Int, private val entries: List<Entry>) {
    private val signedIds = HashMap<Int, String>()
    private var last = -1

    val reviewed: List<Entry> get() = entries

    fun check(index: Int, c: CommitObject) {
        val e = entries.getOrNull(index - start) ?: throw BadCommitException("commit ${index + 1} is not on the list you confirmed")
        if (last >= 0 && index != last + 1) throw BadCommitException("commit ${index + 1} does not follow the commit just signed")
        if (c.tree != e.tree || c.author != e.author || c.message != e.message) {
            throw BadCommitException("commit ${index + 1} differs from the confirmed list in tree, author or message")
        }
        val who = identity(c.committer)
        if (committer != null && who != committer) {
            throw BadCommitException("commit ${index + 1} has another committer than the first commit")
        }
        committer = who
        if (c.parents.size != e.parents.size) throw BadCommitException("commit ${index + 1} has other parents than the confirmed list")
        for ((i, p) in e.parents.withIndex()) {
            val want = when {
                p.entry != null && p.sha != null -> throw BadCommitException("invalid parent in the confirmed list")
                p.entry != null -> signedIds[p.entry] ?: throw BadCommitException("commit ${index + 1} builds on a commit this phone has not signed")
                else -> p.sha
            }
            if (c.parents[i] != want) throw BadCommitException("commit ${index + 1} has other parents than the confirmed list")
        }
        if (last >= 0 && c.parents.firstOrNull() != signedIds[last]) {
            throw BadCommitException("commit ${index + 1} does not build on the commit just signed")
        }
    }

    var committer: String? = null
        private set

    companion object {
        fun identity(person: String): String = person.substring(0, person.lastIndexOf('>') + 1)
    }

    fun done(index: Int, payload: ByteArray, armor: String, sha256: Boolean) {
        signedIds[index] = PgpSig.commitId(PgpSig.signedCommit(payload, armor), sha256)
        last = index
    }
}
