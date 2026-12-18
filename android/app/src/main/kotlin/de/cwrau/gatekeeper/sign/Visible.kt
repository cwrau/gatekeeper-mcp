package de.cwrau.gatekeeper.sign

object Visible {
    private val BLANK = setOf(0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0)

    fun text(s: String, keepNewlines: Boolean = true): String {
        val out = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val cp = s.codePointAt(i)
            i += Character.charCount(cp)
            val t = Character.getType(cp)
            val hidden = t == Character.CONTROL.toInt() || t == Character.FORMAT.toInt() ||
                t == Character.LINE_SEPARATOR.toInt() || t == Character.PARAGRAPH_SEPARATOR.toInt() ||
                t == Character.UNASSIGNED.toInt() || t == Character.PRIVATE_USE.toInt() || t == Character.SURROGATE.toInt() ||
                (t == Character.SPACE_SEPARATOR.toInt() && cp != ' '.code) || cp in BLANK
            when {
                cp == '\n'.code && keepNewlines -> out.append('\n')
                cp == '\t'.code -> out.append("    ")
                hidden -> out.append("⟨U+").append("%04X".format(cp)).append('⟩')
                else -> out.appendCodePoint(cp)
            }
        }
        return out.toString()
    }
}
