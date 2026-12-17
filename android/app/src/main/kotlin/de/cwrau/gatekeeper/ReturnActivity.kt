package de.cwrau.gatekeeper

import android.app.Activity
import android.content.Intent
import android.os.Bundle

class ReturnActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP))
        finish()
    }

    companion object {
        fun uri(applicationId: String): String = "$applicationId://done"
    }
}
