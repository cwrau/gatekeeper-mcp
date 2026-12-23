package de.cwrau.gatekeeper.sign

class BadCommitException(message: String) : IllegalArgumentException(message)

data class CommitObject(
    val tree: String,
    val parents: List<String>,
    val author: String,
    val committer: String,
    val message: String,
) {
    val sha256: Boolean get() = tree.length == 64

    companion object {
        private val ID = Regex("^([0-9a-f]{40}|[0-9a-f]{64})$")

        fun parse(payload: ByteArray): CommitObject {
            if (payload.any { it.toInt() == 0 }) throw BadCommitException("the commit contains a NUL byte")
            val text = String(payload, Charsets.UTF_8)
            if (!text.toByteArray(Charsets.UTF_8).contentEquals(payload)) throw BadCommitException("the commit is not valid UTF-8")
            val sep = text.indexOf("\n\n")
            if (sep < 0) throw BadCommitException("the commit has no message separator")
            val lines = text.substring(0, sep).split("\n")
            val message = text.substring(sep + 2)
            var i = 0
            fun field(key: String): String? {
                if (i >= lines.size) return null
                val l = lines[i]
                if (!l.startsWith("$key ")) return null
                i++
                return l.substring(key.length + 1)
            }
            val tree = field("tree")?.takeIf { ID.matches(it) } ?: throw BadCommitException("the first line must name the tree")
            val parents = ArrayList<String>()
            while (true) {
                val p = field("parent") ?: break
                if (!ID.matches(p) || p.length != tree.length) throw BadCommitException("invalid parent")
                parents.add(p)
            }
            val author = field("author")?.takeIf { it.isNotEmpty() } ?: throw BadCommitException("the author is missing")
            val committer = field("committer")?.takeIf { it.isNotEmpty() } ?: throw BadCommitException("the committer is missing")
            if (i < lines.size) {
                val extra = lines.drop(i).filter { !it.startsWith(" ") }.map { it.substringBefore(' ') }.distinct()
                throw BadCommitException("the commit has headers this app does not show (${extra.joinToString(", ").take(80)}); sign it at the laptop")
            }
            return CommitObject(tree, parents, author, committer, message)
        }
    }
}

data class TagObject(
    val objectId: String,
    val type: String,
    val name: String,
    val tagger: String,
    val message: String,
) {
    fun requireMatches(e: Entry) {
        if (!e.isTag || e.objectId != objectId || e.objectType != type || e.tag != name || e.author != tagger || e.message != message) {
            throw BadCommitException("the tag gpg signs differs from the listed one in target, name, tagger or message")
        }
    }

    companion object {
        private val ID = Regex("^([0-9a-f]{40}|[0-9a-f]{64})$")
        val TYPES = setOf("commit", "tree", "blob", "tag")

        fun parse(payload: ByteArray): TagObject {
            if (payload.any { it.toInt() == 0 }) throw BadCommitException("the tag contains a NUL byte")
            val text = String(payload, Charsets.UTF_8)
            if (!text.toByteArray(Charsets.UTF_8).contentEquals(payload)) throw BadCommitException("the tag is not valid UTF-8")
            val sep = text.indexOf("\n\n")
            if (sep < 0) throw BadCommitException("the tag has no message separator")
            val lines = text.substring(0, sep).split("\n")
            if (lines.size != 4) throw BadCommitException("a tag has the headers object, type, tag and tagger, nothing else; sign it at the laptop")
            val v = listOf("object", "type", "tag", "tagger").mapIndexed { i, key ->
                lines[i].removePrefix("$key ").takeIf { lines[i].startsWith("$key ") && it.isNotEmpty() }
                    ?: throw BadCommitException("the tag header $key is missing or out of order")
            }
            if (!ID.matches(v[0])) throw BadCommitException("the tagged object is not an object id")
            if (v[1] !in TYPES) throw BadCommitException("unknown object type ${v[1].take(20)}")
            if (v[2].any { it < ' ' || it == '\u007f' }) throw BadCommitException("the tag name has a control character")
            return TagObject(v[0], v[1], v[2], v[3], text.substring(sep + 2))
        }
    }
}
