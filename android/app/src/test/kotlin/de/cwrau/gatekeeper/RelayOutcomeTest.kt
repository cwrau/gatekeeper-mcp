package de.cwrau.gatekeeper

import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.api.ForgedResponseException
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.IOException

class RelayOutcomeTest {
    @Test
    fun relayResultsMapToOutcomes() {
        assertEquals(RelayOutcome.Done, RelayOutcome.of { 200 })
        assertEquals(RelayOutcome.Done, RelayOutcome.of { 204 })
        assertEquals(RelayOutcome.ToolRefused(400), RelayOutcome.of { 400 })
        assertEquals(RelayOutcome.Refused("the login is no longer waiting, start it again"), RelayOutcome.of { throw ApiException(410, "the login is no longer waiting, start it again") })
        assertEquals(RelayOutcome.Unreachable("timeout"), RelayOutcome.of { throw IOException("timeout") })
        assertEquals(RelayOutcome.Unreachable("forged answer"), RelayOutcome.of { throw ForgedResponseException("forged answer") })
        assertEquals(RelayOutcome.Unreachable("IOException"), RelayOutcome.of { throw IOException() })
    }
}
