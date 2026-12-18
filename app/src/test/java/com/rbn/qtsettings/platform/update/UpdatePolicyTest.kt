package com.rbn.qtsettings.platform.update

import org.junit.Assert.*
import org.junit.Test
import java.io.File

class UpdatePolicyTest {
    private val current = Identity("app", 17, "2.2.0", "cert")
    private val next = current.copy(code = 18, version = "2.2.1")
    private val item = Release(18, "2.2.1", "a".repeat(40),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "Fix")

    @Test fun onlyAnExactSignedUpgradeIsAccepted() {
        val file = File.createTempFile("update", ".apk")
        try {
            file.writeText("abc")
            item.verify(file, current, next)
            for (bad in listOf(next.copy(name = "other"), next.copy(signer = "unknown"),
                next.copy(code = 19), next.copy(version = "other"))) {
                assertTrue(runCatching { item.verify(file, current, bad) }.isFailure)
            }
            assertTrue(runCatching { item.verify(file, next, next) }.isFailure)
            assertTrue(runCatching { item.verify(file, next.copy(code = 19), next) }.isFailure)
            file.writeText("abd")
            assertTrue(runCatching { item.verify(file, current, next) }.isFailure)
        } finally { file.delete() }
    }

    @Test fun metadataCannotChooseAnArbitraryUrlOrBranch() {
        assertTrue(runCatching { item.copy(commit = "main") }.isFailure)
        assertTrue(runCatching { item.copy(version = "../other") }.isFailure)
        assertTrue(runCatching { item.copy(digest = "123") }.isFailure)
        assertTrue(runCatching { item.copy(notes = "a".repeat(2049)) }.isFailure)
    }

    @Test fun onlyInstalledKeyMayAnnounceARelease() {
        val pair = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val signature = java.security.Signature.getInstance("SHA256withRSA").apply {
            initSign(pair.private)
            update("release".toByteArray())
        }.sign()
        val encode = java.util.Base64.getEncoder()
        val signed = encode.encodeToString("release".toByteArray()) + "." + encode.encodeToString(signature)
        assertEquals("release", verifiedPayload(signed, pair.public))
        assertTrue(runCatching { verifiedPayload("eA==" + signed.substring(signed.indexOf('.')), pair.public) }.isFailure)
    }
}
