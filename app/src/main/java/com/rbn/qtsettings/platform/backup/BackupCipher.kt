package com.rbn.qtsettings.platform.backup

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

object BackupCipher {
    private const val PREFIX = "QT1."
    private val random = SecureRandom()

    private fun cipher(password: String, salt: ByteArray, iv: ByteArray, kind: String, mode: Int): Cipher {
        require(password.length in 12..256)
        val spec = PBEKeySpec(password.toCharArray(), salt, 600000, 256)
        val key = try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally { spec.clearPassword() }
        return try {
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                updateAAD((PREFIX + kind).toByteArray())
            }
        } finally { key.fill(0) }
    }

    fun seal(json: String, password: String, kind: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        val bytes = json.toByteArray()
        require(bytes.size <= 12000000)
        val encrypted = cipher(password, salt, iv, kind, Cipher.ENCRYPT_MODE).doFinal(bytes)
        return PREFIX + Base64.getEncoder().encodeToString(salt + iv + encrypted)
    }

    fun open(text: String, password: String, kind: String): String {
        require(text.startsWith(PREFIX) && text.length <= 16000100)
        val bytes = Base64.getDecoder().decode(text.substring(PREFIX.length))
        require(bytes.size >= 44)
        val cipher = cipher(password, bytes.copyOfRange(0, 16), bytes.copyOfRange(16, 28), kind, Cipher.DECRYPT_MODE)
        return cipher.doFinal(bytes, 28, bytes.size - 28).toString(Charsets.UTF_8)
    }
}
