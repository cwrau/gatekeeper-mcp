package de.cwrau.gatekeeper.sign

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TagObjectTest {
    private val obj = "1111111111111111111111111111111111111111"
    private val tagger = "T <t@example.com> 1 +0000"

    private fun payload(head: String, msg: String = "release\n") = "$head\n\n$msg".toByteArray(Charsets.UTF_8)

    private fun tag(name: String = "v1.0", type: String = "commit") = "object $obj\ntype $type\ntag $name\ntagger $tagger"

    @Test
    fun parsesATag() {
        val t = TagObject.parse(payload(tag(), "release\n\nnotes\n"))
        assertEquals(obj, t.objectId)
        assertEquals("commit", t.type)
        assertEquals("v1.0", t.name)
        assertEquals(tagger, t.tagger)
        assertEquals("release\n\nnotes\n", t.message)
        assertEquals("", TagObject.parse(payload(tag(), "")).message)
    }

    @Test
    fun refusesWhatItCannotShow() {
        val bad = listOf(
            "object $obj\ntype commit\ntag v1\ntagger $tagger\nencoding x",
            "object $obj\ntype commit\ntag v1\ntagger $tagger\ngpgsig x",
            "type commit\nobject $obj\ntag v1\ntagger $tagger",
            "object abc\ntype commit\ntag v1\ntagger $tagger",
            "object $obj\ntype ref\ntag v1\ntagger $tagger",
            "object $obj\ntype commit\ntag \ntagger $tagger",
            "object $obj\ntype commit\ntag v\u00011\ntagger $tagger",
            "object $obj\ntype commit\ntag v1",
            "object $obj\ntype commit\ntag v1\ntagger ",
            "tree ${"4".repeat(40)}\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000",
        )
        for (h in bad) assertThrows(h, BadCommitException::class.java) { TagObject.parse(payload(h)) }
        assertThrows(BadCommitException::class.java) { TagObject.parse("object $obj\ntype commit\ntag v1\ntagger $tagger\n".toByteArray()) }
        assertThrows(BadCommitException::class.java) { TagObject.parse(payload(tag(), "nul\u0000\n")) }
        assertThrows(BadCommitException::class.java) { TagObject.parse(byteArrayOf(*payload(tag(), ""), 0xC3.toByte())) }
    }

    private fun entry(
        name: String = "v1.0", objectId: String = obj, type: String = "commit", who: String = tagger, msg: String = "release\n",
    ) = Entry("", emptyList(), who, msg, null, kind = "tag", objectId = objectId, objectType = type, tag = name)

    @Test
    fun matchesOnlyTheListedTag() {
        val t = TagObject.parse(payload(tag()))
        t.requireMatches(entry())
        assertThrows(BadCommitException::class.java) { t.requireMatches(entry(name = "v2.0")) }
        assertThrows(BadCommitException::class.java) { t.requireMatches(entry(objectId = "2".repeat(40))) }
        assertThrows(BadCommitException::class.java) { t.requireMatches(entry(type = "tree")) }
        assertThrows(BadCommitException::class.java) { t.requireMatches(entry(who = "X <x@example.com> 1 +0000")) }
        assertThrows(BadCommitException::class.java) { t.requireMatches(entry(msg = "other\n")) }
        assertThrows(BadCommitException::class.java) { t.requireMatches(Entry(obj, emptyList(), tagger, "release\n", null)) }
    }

    @Test
    fun parsesATagEntryAndRefusesUnknownKinds() {
        val o = JSONObject().put("tree", "").put("parents", JSONArray()).put("author", tagger).put("message", "m\n")
            .put("kind", "tag").put("object", obj).put("object_type", "commit").put("tag", "v1.0")
        val e = SignView.parseEntry(o)
        assertTrue(e.isTag)
        assertEquals("v1.0", e.tag)
        assertEquals(obj, e.objectId)
        assertEquals("commit", e.objectType)
        val c = SignView.parseEntry(JSONObject().put("tree", obj).put("parents", JSONArray()).put("author", tagger).put("message", "m\n"))
        assertFalse(c.isTag)
        assertNull(c.changes)
        assertThrows(IllegalArgumentException::class.java) { SignView.parseEntry(o.put("kind", "future")) }
        assertThrows(IllegalArgumentException::class.java) { SignView.parseEntry(o.put("kind", "tag").put("object", "abc")) }
    }
}
