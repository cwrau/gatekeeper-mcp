package de.cwrau.gatekeeper.sign

import org.junit.Assert.assertEquals
import org.junit.Test

class VisibleTest {
    @Test
    fun keepsPlainText() {
        assertEquals("fix: ä € 𝄞 x\nnext", Visible.text("fix: ä € 𝄞 x\nnext"))
        assertEquals("a    b", Visible.text("a\tb"))
    }

    @Test
    fun marksWhatDoesNotShow() {
        assertEquals("a⟨U+202E⟩b⟨U+200B⟩c", Visible.text("a\u202Eb\u200Bc"))
        assertEquals("⟨U+0000⟩⟨U+001B⟩⟨U+2028⟩⟨U+E000⟩", Visible.text("\u0000\u001B\u2028\uE000"))
        assertEquals("⟨U+00A0⟩⟨U+3000⟩⟨U+3164⟩⟨U+2800⟩⟨U+FFA0⟩", Visible.text("\u00A0\u3000\u3164\u2800\uFFA0"))
        assertEquals("a⟨U+000A⟩b", Visible.text("a\nb", keepNewlines = false))
    }
}
