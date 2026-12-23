package de.cwrau.gatekeeper

import android.app.Activity
import android.graphics.Typeface
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import de.cwrau.gatekeeper.api.Choice
import de.cwrau.gatekeeper.api.Offer
import de.cwrau.gatekeeper.api.Preview
import de.cwrau.gatekeeper.sign.Visible

class RememberPanel(
    private val activity: Activity,
    private val offer: Offer,
    private val reason: () -> String,
    private val onPreview: (Choice) -> Unit,
    private val onConfirm: (Choice) -> Unit,
) {
    private val selected = offer.defaults(true).toMutableMap()
    private val fixed = LinkedHashSet<String>()
    private var date = ""
    private var shown: Choice? = null
    private val result = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

    val view: LinearLayout = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

    init {
        for (g in offer.groups) {
            view.addView(label(line(g.title), bold = true))
            val radios = RadioGroup(activity)
            for (o in g.options) {
                radios.addView(RadioButton(activity).apply {
                    id = View.generateViewId()
                    text = if (o.broad) activity.getString(R.string.remember_broad, line(o.label)) else line(o.label)
                    isChecked = selected[g.id] == o.id
                    setOnClickListener {
                        selected[g.id] = o.id
                        clear()
                    }
                })
            }
            view.addView(radios)
        }
        if (offer.args.isNotEmpty()) {
            view.addView(label(activity.getString(R.string.remember_args), bold = true))
            for (a in offer.args) {
                view.addView(CheckBox(activity).apply {
                    text = line(a.name + " = " + a.value)
                    setOnCheckedChangeListener { _, on ->
                        if (on) fixed.add(a.name) else fixed.remove(a.name)
                        clear()
                    }
                })
            }
        }
        view.addView(EditText(activity).apply {
            hint = activity.getString(R.string.remember_date)
            contentDescription = activity.getString(R.string.remember_date)
            inputType = InputType.TYPE_CLASS_DATETIME
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    date = s?.toString()?.trim().orEmpty()
                    clear()
                }
            })
        })
        if (offer.allow) view.addView(button(activity.getString(R.string.remember_preview_allow)) { preview(true) })
        view.addView(button(activity.getString(R.string.remember_preview_deny)) { preview(false) })
        view.addView(result)
    }

    private fun line(s: String) = Visible.text(s, keepNewlines = false)

    private fun label(s: String, bold: Boolean = false) = TextView(activity).apply {
        text = s
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun button(s: String, onClick: () -> Unit) = Button(activity).apply {
        text = s
        isAllCaps = false
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun clear() {
        shown = null
        result.removeAllViews()
    }

    private fun preview(approve: Boolean) {
        clear()
        val choice = Choice(
            approve,
            if (approve) selected.toMap() else selected.filterKeys { it != de.cwrau.gatekeeper.api.Remember.THEN },
            date = date,
            fix = fixed.toList(),
            reason = if (approve) "" else reason(),
        )
        shown = choice
        onPreview(choice)
    }

    fun show(choice: Choice, preview: Preview) {
        if (shown !== choice) return
        result.removeAllViews()
        val sentence = line(preview.text)
        result.addView(label(if (preview.broad) activity.getString(R.string.remember_broad, sentence) else sentence, bold = preview.broad))
        result.addView(button(activity.getString(if (choice.approve) R.string.remember_confirm_allow else R.string.remember_confirm_deny)) { onConfirm(choice) })
    }
}
