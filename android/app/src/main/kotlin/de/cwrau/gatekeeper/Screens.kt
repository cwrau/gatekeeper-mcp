package de.cwrau.gatekeeper

import android.view.inputmethod.InputMethodManager
import android.widget.ScrollView

object Screens {
    fun toStatus(scroll: ScrollView) {
        scroll.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(scroll.windowToken, 0)
        scroll.scrollTo(0, 0)
    }
}
