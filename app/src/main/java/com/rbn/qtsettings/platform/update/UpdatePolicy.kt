package com.rbn.qtsettings.platform.update

import java.io.File
import java.security.MessageDigest
import org.json.JSONObject

internal data class Release(val code: Long, val version: String, val commit: String, val digest: String, val notes: String) {
    init {
        require(code in 1L..2100000000L && version.matches(Regex("[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}")))
        require(commit.matches(Regex("[0-9a-f]{40}")) && digest.matches(Regex("[0-9a-f]{64}")))
        require(notes.length <= 2048)
    }

    fun verify(file: File, installed: Identity, candidate: Identity) {
        require(candidate.name == installed.name && candidate.signer == installed.signer)
        require(code > installed.code && code == candidate.code && version == candidate.version)
        val hash = MessageDigest.getInstance("SHA-256")
        file.inputStream().use {
            val buffer = ByteArray(65536)
            while (true) {
                val n = it.read(buffer)
                if (n < 0) break
                hash.update(buffer, 0, n)
            }
        }
        require(hash.digest().joinToString("") { "%02x".format(it) } == digest)
    }

    companion object {
        fun parse(json: String): Release = JSONObject(json).run {
            Release(getLong("code"), getString("version"), getString("commit"), getString("sha256"), getString("notes"))
        }
    }
}

internal data class Identity(val name: String, val code: Long, val version: String, val signer: String)

// Verify before displaying notes. The public key comes from the installed APK.
internal fun verifiedPayload(envelope: String, key: java.security.PublicKey): String {
    val parts = envelope.trim().split('.')
    require(parts.size == 2 && envelope.length <= 16384)
    val decode = java.util.Base64.getDecoder()
    val payload = decode.decode(parts[0])
    val verifier = java.security.Signature.getInstance("SHA256withRSA")
    verifier.initVerify(key)
    verifier.update(payload)
    require(verifier.verify(decode.decode(parts[1])))
    return payload.toString(Charsets.UTF_8)
}
