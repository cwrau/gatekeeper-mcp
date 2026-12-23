package de.cwrau.gatekeeper

import android.app.Activity
import android.content.Context
import android.content.SharedPreferences
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import de.cwrau.gatekeeper.sign.CardSerial
import de.cwrau.gatekeeper.sign.PinKeys
import de.cwrau.gatekeeper.sign.PinSeal
import de.cwrau.gatekeeper.sign.PinStore
import de.cwrau.gatekeeper.sign.PinVault
import de.cwrau.gatekeeper.sign.StoredPin
import de.cwrau.gatekeeper.sign.Visible
import org.json.JSONException
import org.json.JSONObject
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.UnrecoverableKeyException
import java.util.Base64
import javax.crypto.Cipher

class PrefsPinStore(context: Context) : PinStore {
    private val p: SharedPreferences = context.getSharedPreferences("pins", Context.MODE_PRIVATE)

    override fun load(): Map<String, StoredPin> {
        val out = LinkedHashMap<String, StoredPin>()
        for (serial in p.all.keys.sorted()) {
            if (CardSerial.of(serial) != null) out[serial] = parse(p.getString(serial, "").orEmpty())
        }
        return out
    }

    private fun parse(s: String): StoredPin = try {
        val o = JSONObject(s)
        StoredPin(Base64.getDecoder().decode(o.getString("blob")), o.optString("name", ""), if (o.has("tries")) o.getInt("tries") else null)
    } catch (_: JSONException) {
        StoredPin(ByteArray(0), "", null)
    } catch (_: IllegalArgumentException) {
        StoredPin(ByteArray(0), "", null)
    }

    override fun put(serial: String, pin: StoredPin) {
        val o = JSONObject().put("blob", Base64.getEncoder().encodeToString(pin.blob)).put("name", pin.name)
        pin.triesAtUse?.let { o.put("tries", it) }
        check(p.edit().putString(serial, o.toString()).commit()) { "the saved PIN could not be written" }
    }

    override fun remove(serial: String) {
        p.edit().remove(serial).apply()
    }
}

object KeystorePinKeys : PinKeys {
    private fun alias(serial: String) = "gatekeeper-pin-$serial"

    private fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun publicKey(serial: String): PublicKey {
        if (opener(serial) == null) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) throw IllegalStateException("saving a PIN needs Android 11")
            delete(serial)
            try {
                generate(serial, strongBox = true)
            } catch (_: ProviderException) {
                generate(serial, strongBox = false)
            }
        }
        return store().getCertificate(alias(serial))?.publicKey ?: throw IllegalStateException("the key for the PIN could not be created")
    }

    override fun opener(serial: String): Cipher? = try {
        (store().getKey(alias(serial), null) as? PrivateKey)?.let { k ->
            Cipher.getInstance(PinSeal.TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, k, PinSeal.SPEC) }
        }
    } catch (_: KeyPermanentlyInvalidatedException) {
        null
    } catch (_: UnrecoverableKeyException) {
        null
    }

    override fun delete(serial: String) {
        store().deleteEntry(alias(serial))
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun generate(serial: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias(serial), KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").apply {
            initialize(spec.build())
            generateKeyPair()
        }
    }
}

object SavedPins {
    @Volatile private var vault: PinVault? = null

    @Synchronized
    fun vault(context: Context): PinVault = vault ?: PinVault(PrefsPinStore(context.applicationContext), KeystorePinKeys).also { vault = it }

    fun supported(context: Context): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
        context.getSystemService(BiometricManager::class.java)?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun card(context: Context, name: String, serial: String): String =
        if (name.isEmpty()) context.getString(R.string.card_unnamed, serial) else context.getString(R.string.card_named, Visible.text(name, keepNewlines = false), serial)

    fun accepted(context: Context, serial: String, saved: Boolean, keep: StoredPin?): String? {
        if (!saved && keep == null) return null
        return try {
            vault(context).worked(serial, keep)
            if (keep == null) null else context.getString(R.string.saved_pin_kept)
        } catch (e: Exception) {
            context.getString(R.string.saved_pin_not_kept, e.message ?: e.javaClass.simpleName)
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    fun release(activity: Activity, card: String, cipher: Cipher, opened: (Cipher) -> Unit, stopped: (CharSequence) -> Unit) {
        var answered = false
        fun once(f: () -> Unit) {
            if (answered) return
            answered = true
            f()
        }
        val cancelled = activity.getString(R.string.cancel)
        BiometricPrompt.Builder(activity)
            .setTitle(activity.getString(R.string.saved_pin_release_title))
            .setSubtitle(card)
            .setDescription(activity.getString(R.string.saved_pin_release_text))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton(cancelled, activity.mainExecutor) { _, _ -> once { stopped(cancelled) } }
            .build()
            .authenticate(BiometricPrompt.CryptoObject(cipher), CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = once {
                    val c = result.cryptoObject?.cipher
                    if (c == null) stopped("no confirmation") else opened(c)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = once { stopped(errString) }
            })
    }
}
