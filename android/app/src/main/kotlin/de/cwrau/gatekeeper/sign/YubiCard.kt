package de.cwrau.gatekeeper.sign

import com.yubico.yubikit.core.keys.EllipticCurveValues
import com.yubico.yubikit.core.keys.PublicKeyValues
import com.yubico.yubikit.openpgp.KeyRef
import com.yubico.yubikit.openpgp.OpenPgpSession

class YubiCard(private val s: OpenPgpSession) : Card {
    override fun signingPublicKey(): ByteArray? {
        val k = try {
            s.getPublicKey(KeyRef.SIG)
        } catch (_: Exception) {
            return null
        }
        return (k as? PublicKeyValues.Cv25519)?.takeIf { it.curveParams == EllipticCurveValues.Ed25519 }?.bytes
    }

    override fun pinTriesLeft(): Int = s.pinStatus.attemptsUser

    override fun verifyPin(pin: CharArray) = s.verifyUserPin(pin, false)

    override fun sign(digest: ByteArray): ByteArray = s.sign(digest)

    override fun signatureCounter(): Int = s.signatureCounter

    val serial: Int get() = s.aid.serial
}
