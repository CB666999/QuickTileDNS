package com.rbn.qtsettings.platform.backup

import org.junit.Assert.*
import org.junit.Test

class BackupCipherTest {
    @Test fun encryptionAuthenticatesPurposePasswordAndContents() {
        val key = "test-password-123"
        val json = """{"name":"Küche"}"""
        val text = BackupCipher.seal(json, key, "filters")
        assertNotEquals(text, BackupCipher.seal(json, key, "filters"))
        assertEquals(json, BackupCipher.open(text, key, "filters"))
        assertTrue(runCatching { BackupCipher.open(text, key, "settings") }.isFailure)
        assertTrue(runCatching { BackupCipher.open(text, key + "x", "filters") }.isFailure)
        val altered = text.replaceRange(44, 45, if (text[44] == 'A') "B" else "A")
        assertTrue(runCatching { BackupCipher.open(altered, key, "filters") }.isFailure)
        assertTrue(runCatching { BackupCipher.seal(json, "short", "filters") }.isFailure)
    }
}
