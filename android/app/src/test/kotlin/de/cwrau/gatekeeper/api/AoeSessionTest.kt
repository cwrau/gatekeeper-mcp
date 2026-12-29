package de.cwrau.gatekeeper.api

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AoeSessionTest {
    private val id = "0f826efecdbc4eb4"
    private val link = "https://aoe.example.com/session/$id"

    private fun parse(id: String, title: String?, url: String?): AoeSession? {
        val s = JSONObject().put("id", id)
        title?.let { s.put("title", it) }
        url?.let { s.put("url", it) }
        return AoeSession.parse(JSONObject().put("aoe_session", s))
    }

    @Test
    fun namesTheSessionByTitleAndId() {
        val s = parse(id, "Fix the build", link)!!
        assertEquals("\u2068Fix the build\u2069 ($id)", s.label)
        assertEquals("Fix the build", s.name)
        assertEquals(link, s.url)
        val bare = parse(id, null, null)!!
        assertEquals(id, bare.label)
        assertEquals(id, bare.name)
        assertNull(bare.url)
    }

    @Test
    fun marksHiddenCharactersInTheTitle() {
        assertEquals("a⟨U+202E⟩b⟨U+000A⟩c", parse(id, "a\u202Eb\nc", null)!!.name)
    }

    @Test
    fun opensOnlyTheHttpsPageOfThatSession() {
        for (bad in listOf("http://aoe.example.com/session/$id", "javascript:alert(1)//session/$id", "intent://x/session/$id", "https://u@aoe.example.com/session/$id", "https:///session/$id", "$link?x", "$link#x", "https://aoe.example.com/session/ffffffffffffffff", "not a url")) {
            assertNull(bad, parse(id, "t", bad)!!.url)
        }
    }

    @Test
    fun missingOrBadIdsAreNoSession() {
        assertNull(AoeSession.parse(JSONObject()))
        assertNull(parse("../x", "t", link))
    }
}
