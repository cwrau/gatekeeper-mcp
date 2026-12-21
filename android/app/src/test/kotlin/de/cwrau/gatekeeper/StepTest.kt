package de.cwrau.gatekeeper

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StepTest {
    private fun shows(s: Step) = Triple(s.form, s.details, s.close)

    @Test
    fun submittingLeavesTheFormAtOnceAndOnlyOnce() {
        val s = Step()
        assertEquals(Triple(true, true, false), shows(s))
        assertTrue(s.begin())
        assertEquals(Triple(false, false, false), shows(s))
        assertFalse(s.begin())
    }

    @Test
    fun aDeliveredAnswerCanBeLeftBeforeTheResult() {
        val s = Step()
        s.begin()
        s.sent()
        assertEquals(Triple(false, false, true), shows(s))
        assertFalse(s.begin())
    }

    @Test
    fun aDeliveredAnswerNeverBringsTheFormBack() {
        val s = Step()
        s.begin()
        s.sent()
        s.finish(end = false)
        assertTrue(s.done)
        assertFalse(s.form)
    }

    @Test
    fun aCancelledConfirmationShowsTheFormAgain() {
        val s = Step()
        s.begin()
        s.finish(end = false)
        assertEquals(Triple(true, true, false), shows(s))
        assertTrue(s.begin())
    }

    @Test
    fun theResultHasNoFormAndStays() {
        val s = Step()
        s.begin()
        s.finish(end = true)
        assertEquals(Triple(false, true, true), shows(s))
        assertTrue(s.done)
        assertFalse(s.begin())
        s.sent()
        assertTrue(s.done)
    }
}
