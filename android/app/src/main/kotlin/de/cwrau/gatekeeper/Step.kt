package de.cwrau.gatekeeper

class Step {
    private enum class At { FORM, BUSY, SENT, DONE }

    private var at = At.FORM

    val form: Boolean get() = at == At.FORM
    val done: Boolean get() = at == At.DONE
    val details: Boolean get() = form || done
    val close: Boolean get() = at == At.SENT || done

    fun begin(): Boolean {
        if (!form) return false
        at = At.BUSY
        return true
    }

    fun sent() {
        if (at == At.BUSY) at = At.SENT
    }

    fun finish(end: Boolean) {
        at = if (end || close) At.DONE else At.FORM
    }
}
