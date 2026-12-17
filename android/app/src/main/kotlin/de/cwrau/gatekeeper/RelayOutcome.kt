package de.cwrau.gatekeeper

import de.cwrau.gatekeeper.api.ApiException

sealed interface RelayOutcome {
    data object Done : RelayOutcome

    data object Expired : RelayOutcome

    data class ToolRefused(val status: Int) : RelayOutcome

    data class Refused(val message: String) : RelayOutcome

    data class Unreachable(val message: String) : RelayOutcome

    companion object {
        fun of(relay: () -> Int): RelayOutcome = try {
            val status = relay()
            if (status in 200..299) Done else ToolRefused(status)
        } catch (e: ApiException) {
            Refused(e.message ?: "HTTP ${e.status}")
        } catch (e: Exception) {
            Unreachable(e.message ?: e.javaClass.simpleName)
        }
    }
}
