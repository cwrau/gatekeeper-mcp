package de.cwrau.gatekeeper

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Test

class PinFieldTest {
    private fun variation(shown: Boolean) = PinField.inputType(shown) and InputType.TYPE_MASK_VARIATION

    @Test
    fun hiddenIsAPasswordAndShownIsAVisiblePassword() {
        assertEquals(InputType.TYPE_TEXT_VARIATION_PASSWORD, variation(false))
        assertEquals(InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD, variation(true))
    }

    @Test
    fun bothAreSingleLineTextWithoutSuggestions() {
        for (shown in listOf(false, true)) {
            val type = PinField.inputType(shown)
            assertEquals(InputType.TYPE_CLASS_TEXT, type and InputType.TYPE_MASK_CLASS)
            assertEquals(InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, type and InputType.TYPE_MASK_FLAGS)
        }
    }
}
