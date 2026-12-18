package de.cwrau.gatekeeper.sign

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CommitObjectTest {
    private val tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    private val parent = "1111111111111111111111111111111111111111"

    private fun payload(head: String, msg: String = "subject\n\nbody\n") = "$head\n\n$msg".toByteArray(Charsets.UTF_8)

    @Test
    fun parsesAPlainCommit() {
        val c = CommitObject.parse(payload("tree $tree\nparent $parent\nauthor A <a@example.com> 1 +0000\ncommitter C <c@example.com> 2 +0100"))
        assertEquals(tree, c.tree)
        assertEquals(listOf(parent), c.parents)
        assertEquals("A <a@example.com> 1 +0000", c.author)
        assertEquals("C <c@example.com> 2 +0100", c.committer)
        assertEquals("subject\n\nbody\n", c.message)
    }

    @Test
    fun keepsUnicodeExact() {
        val c = CommitObject.parse(payload("tree $tree\nauthor Ünï <a@example.com> 1 +0000\ncommitter C <c@example.com> 2 +0000", "fix: ä€\n"))
        assertEquals("fix: ä€\n", c.message)
        assertTrue(c.author.startsWith("Ünï"))
    }

    @Test
    fun refusesWhatItCannotShow() {
        val bad = listOf(
            payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000\nencoding ISO-8859-1"),
            payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000\nmergetag object x\n type commit"),
            payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000\ngpgsig -----BEGIN"),
            payload("parent $parent\ntree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000"),
            payload("tree $tree\nparent ${"A".repeat(40)}\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000"),
            payload("tree $tree\nparent ${"1".repeat(64)}\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000"),
            payload("tree $tree\ncommitter C <c> 2 +0000"),
            payload("tree $tree\nauthor A <a> 1 +0000"),
            "tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000\n".toByteArray(),
            payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000", "nul\u0000\n"),
            byteArrayOf(*payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000", ""), 0xC3.toByte()),
        )
        for (p in bad) assertThrows(String(p), BadCommitException::class.java) { CommitObject.parse(p) }
    }

    @Test
    fun namesTheHeadersItRefuses() {
        val e = assertThrows(BadCommitException::class.java) {
            CommitObject.parse(payload("tree $tree\nauthor A <a> 1 +0000\ncommitter C <c> 2 +0000\nencoding ISO-8859-1"))
        }
        assertTrue(e.message!!.contains("encoding"))
    }
}
