package de.cwrau.gatekeeper

import android.app.Activity
import android.graphics.Typeface
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import de.cwrau.gatekeeper.sign.Entry
import de.cwrau.gatekeeper.sign.Visible

object EntryViews {
    private fun dp(a: Activity, v: Int): Int = (v * a.resources.displayMetrics.density).toInt()

    private fun text(a: Activity, s: String, bold: Boolean = false, mono: Boolean = false): TextView = TextView(a).apply {
        text = s
        setPadding(0, dp(a, 4), 0, dp(a, 4))
        if (bold) setTypeface(typeface, Typeface.BOLD)
        if (mono) typeface = Typeface.MONOSPACE
    }

    fun countText(a: Activity, entries: List<Entry>): String =
        if (entries.firstOrNull()?.isTag == true) a.getString(R.string.sign_count_tag) else a.resources.getQuantityString(R.plurals.sign_count, entries.size, entries.size)

    private fun tag(a: Activity, index: Int, e: Entry): View {
        val box = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(a, 10), 0, dp(a, 10))
        }
        val subject = e.message.substringBefore('\n')
        val body = e.message.substringAfter('\n', "").trim('\n')
        box.addView(text(a, a.getString(R.string.sign_tag, Visible.text(e.tag, keepNewlines = false)), bold = true))
        box.addView(text(a, a.getString(R.string.sign_tag_target, Visible.text(e.objectType, keepNewlines = false), Visible.text(e.objectId.take(12), keepNewlines = false))))
        box.addView(text(a, a.getString(R.string.sign_tagger, Visible.text(e.author, keepNewlines = false))))
        if (subject.isNotEmpty()) box.addView(text(a, Visible.text(subject, keepNewlines = false), bold = true))
        if (body.isNotEmpty()) box.addView(text(a, Visible.text(body)))
        return box
    }

    fun entry(a: Activity, index: Int, e: Entry): View {
        if (e.isTag) return tag(a, index, e)
        val box = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(a, 10), 0, dp(a, 10))
        }
        val subject = e.message.substringBefore('\n')
        val body = e.message.substringAfter('\n', "").trim('\n')
        box.addView(text(a, "${index + 1}. ${Visible.text(subject, keepNewlines = false)}", bold = true))
        if (body.isNotEmpty()) box.addView(text(a, Visible.text(body)))
        box.addView(text(a, a.getString(R.string.sign_author, Visible.text(e.author, keepNewlines = false))))
        val parents = e.parents.joinToString(", ") { p -> p.sha?.take(10) ?: a.getString(R.string.sign_parent_entry, (p.entry ?: 0) + 1) }
        box.addView(text(a, a.getString(R.string.sign_parents, parents.ifEmpty { a.getString(R.string.sign_root) })))
        val ch = e.changes
        if (ch == null) {
            box.addView(text(a, a.getString(R.string.sign_no_changes_listed)))
        } else {
            val r = a.resources
            box.addView(text(a, r.getQuantityString(R.plurals.sign_changes, ch.fileCount, ch.fileCount, ch.added, ch.removed) + if (ch.truncated) " " + a.getString(R.string.sign_changes_truncated) else ""))
            val lines = ch.files.joinToString("\n") { f ->
                val counts = if (f.binary) "bin" else "+${f.added} -${f.removed}"
                "$counts  ${Visible.text(f.path, keepNewlines = false)}"
            }
            if (lines.isNotEmpty()) box.addView(text(a, lines, mono = true))
            if (ch.fileCount > ch.files.size) box.addView(text(a, (ch.fileCount - ch.files.size).let { r.getQuantityString(R.plurals.sign_more_files, it, it) }))
        }
        return box
    }
}
