package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class ServfailDiagnosisTest {
    private fun answer(vararg codes: Int): ByteArray {
        val base = DnsMessage.servfail(DnsMessage.buildQuery("example.org"))!!
        if (codes.isEmpty()) return base
        // Root owner, OPT, UDP size=1232, EDNS version=0, option data.
        val opt = byteArrayOf(0, 0, 41, 4, 208.toByte(), 0, 0, 0, 0, 0, 0)
        put16(opt, 9, 6 * codes.size)
        val options = codes.flatMap { code ->
            listOf(0.toByte(), 15.toByte(), 0.toByte(), 2.toByte(),
                (code shr 8).toByte(), code.toByte())
        }.toByteArray()
        put16(base, 10, 1)
        return base + opt + options
    }

    @Test fun onlyDocumentedIntentionalTestNamesAreRecognized() {
        assertEquals("BAD_SIGNATURE", dnssecTestKind("123-badsig.test-alg15.dnscheck.tools"))
        assertEquals("EXPIRED_SIGNATURE", dnssecTestKind("ABC-expiredsig3600.test-alg18-ipv6.dnscheck.tools."))
        assertEquals("MISSING_SIGNATURE", dnssecTestKind("nosig.go.dnscheck.tools"))
        assertNull(dnssecTestKind("badsig.test.dnscheck.tools.example.org"))
        assertNull(dnssecTestKind("badsig.example.org"))
        assertNull(dnssecTestKind("nosig-badsig.test.dnscheck.tools"))
        assertNull(dnssecTestKind("unrelated.test.dnscheck.tools"))
        assertNull(dnssecTestKind("nosig.unrelated.dnscheck.tools"))
    }

    @Test fun realDnssecEdeAndTestIntentRemainSeparateFromUnknownCause() {
        assertEquals("DNSSEC_EDE_6", servfailCause("example.org", answer(6)))
        assertEquals("DNSSEC_EDE_7", servfailCause("example.org", answer(23, 7)))
        assertEquals("OTHER_EDE", servfailCause("example.org", answer(23)))
        assertEquals("UNSPECIFIED", servfailCause("example.org", answer()))
        assertEquals("DNSSEC_TEST_BAD_SIGNATURE:UNSPECIFIED",
            servfailCause("badsig.test.dnscheck.tools", answer()))
        assertEquals("DNSSEC_TEST_MISSING_SIGNATURE:DNSSEC_EDE_10",
            servfailCause("nosig.test.dnscheck.tools", answer(10)))
        assertEquals("DNSSEC_TEST_EXPIRED_SIGNATURE:OTHER_EDE",
            servfailCause("expiredsig.test.dnscheck.tools", answer(23)))
    }

    @Test fun malformedOptionsCannotBeMistakenForDnssecErrors() {
        val valid = answer(6)
        for (size in 0 until valid.size) assertNull(servfailEde(valid.copyOf(size)))
        assertEquals(6, servfailEde(valid))
        val before = valid.copyOf()
        servfailCause("example.org", valid)
        assertArrayEquals(before, valid)
        val wrongLength = valid.copyOf().apply { put16(this, size - 4, 1) }
        assertNull(servfailEde(wrongLength))
        val successful = valid.copyOf().apply { this[3] = 0x80.toByte() }
        assertNull(servfailEde(successful))
    }

    @Test fun everyReplySourceStaysVisibleWithoutChangingFailureCountOrHealth() {
        val ledger = DiagnosisLedger(0, 1000, 0)
        val cause = servfailCause("nosig.test.dnscheck.tools", answer(10))
        for (source in listOf("UPSTREAM", "CACHE", "COALESCED")) {
            ledger.query(10, "DoT", QueryStatus.FAILED, 0)
            ledger.servfail(10, "DoT", source, cause)
        }
        ledger.query(20, "DoT", QueryStatus.FAILED, 0) // real local/transport failure
        ledger.probe(30, "DoT", "OK", 15)
        val result = ledger.snapshot(40)
        assertEquals(4L, result.dot.failed)
        assertEquals(3L, result.servfailReplies.values.sum())
        assertEquals(setOf("DoT:UPSTREAM:$cause", "DoT:CACHE:$cause", "DoT:COALESCED:$cause"),
            result.servfailReplies.keys)
        assertFalse(result.failureOpen)
        assertEquals(1L, result.probeOk)
    }
}
