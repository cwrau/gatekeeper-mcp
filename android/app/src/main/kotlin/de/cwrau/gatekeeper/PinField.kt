package de.cwrau.gatekeeper

import android.content.Context
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import de.cwrau.gatekeeper.sign.Pin

class PinField(context: Context) : LinearLayout(context) {
    private val input = EditText(context)
    private val toggle = ImageButton(context)
    private var shown = false

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        input.hint = context.getString(R.string.card_pin)
        input.contentDescription = context.getString(R.string.card_pin)
        input.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
        input.setAutofillHints(View.AUTOFILL_HINT_PASSWORD)
        addView(input, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val size = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, 48f, resources.displayMetrics).toInt()
        val ripple = TypedValue()
        context.theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, ripple, true)
        toggle.setBackgroundResource(ripple.resourceId)
        toggle.setOnClickListener { show(!shown) }
        addView(toggle, LayoutParams(size, size))
        show(false)
    }

    private fun show(on: Boolean) {
        shown = on
        val at = input.selectionEnd
        input.inputType = inputType(on)
        if (at >= 0) input.setSelection(at)
        toggle.setImageResource(if (on) R.drawable.ic_pin_hide else R.drawable.ic_pin_show)
        toggle.contentDescription = context.getString(if (on) R.string.card_pin_hide else R.string.card_pin_show)
    }

    fun focusInput() {
        input.requestFocus()
    }

    fun take(): CharArray {
        val chars = Pin.chars(input.text)
        wipe()
        return chars
    }

    fun wipe() {
        input.text.clear()
        show(false)
    }

    companion object {
        fun inputType(shown: Boolean): Int = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            if (shown) InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD else InputType.TYPE_TEXT_VARIATION_PASSWORD
    }
}
