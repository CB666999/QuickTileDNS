package com.rbn.qtsettings.platform.update

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal object UpdateKey {
    private val key = DeviceSecret("quicktile.github.read")
    fun seal(token: String, repository: String): String {
        require(token.matches(Regex("github_pat_[A-Za-z0-9_]{20,300}")))
        return key.seal(token, repository)
    }
    fun open(value: String, repository: String) = key.open(value, repository)
    fun clear() = key.clear()
}

internal class DeviceSecret(private val alias: String) {
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun seal(token: String, binding: String? = null): String {
        val key = store().getKey(alias, null) as? SecretKey ?:
            KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
                generateKey()
            }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (binding != null) cipher.updateAAD(binding.toByteArray())
        return Base64.getEncoder().encodeToString(cipher.iv + cipher.doFinal(token.toByteArray()))
    }

    fun open(value: String, binding: String? = null): String {
        val bytes = Base64.getDecoder().decode(value)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, store().getKey(alias, null), GCMParameterSpec(128, bytes, 0, 12))
        if (binding != null) cipher.updateAAD(binding.toByteArray())
        return cipher.doFinal(bytes, 12, bytes.size - 12).toString(Charsets.UTF_8)
    }

    fun clear() = store().deleteEntry(alias)
}
