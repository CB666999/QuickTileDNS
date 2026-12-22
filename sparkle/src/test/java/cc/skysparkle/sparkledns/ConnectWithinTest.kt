package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ConnectWithinTest {

    @Test fun shortOutageIsBridgedInsteadOfResettingTheApp() {
        ServerSocket(0).use { server ->
            var tries = 0
            val socket = connectWithin(3000, 50, { false }) { timeout ->
                if (++tries <= 3) throw NoRouteToHostException("Network is unreachable")
                Socket().apply { connect(InetSocketAddress("127.0.0.1", server.localPort), timeout) }
            }
            socket.use { assertTrue(it.isConnected) }
            assertEquals(4, tries)
        }
    }

    @Test fun refusedConnectionIsNotRepeated() {
        var tries = 0
        try {
            connectWithin(3000, 50, { false }) { ++tries; throw ConnectException("Connection refused") }
            fail("refused connect must fail")
        } catch (_: ConnectException) { }
        assertEquals(1, tries)
    }

    @Test fun timeoutIsNotRepeatedBecauseItUsedTheBudget() {
        var tries = 0
        try {
            connectWithin(3000, 50, { false }) { ++tries; throw SocketTimeoutException("connect timed out") }
            fail("timeout must fail")
        } catch (_: SocketTimeoutException) { }
        assertEquals(1, tries)
    }

    @Test fun persistentOutageEndsWithinTheBudget() {
        val started = System.nanoTime()
        var tries = 0
        try {
            connectWithin(600, 100, { false }) { ++tries; throw NoRouteToHostException("Network is unreachable") }
            fail("persistent outage must fail")
        } catch (_: IOException) { }
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("tries=$tries", tries in 3..7)
        assertTrue("elapsed=$elapsedMs", elapsedMs < 900)
    }

    @Test fun stoppedFlowDoesNotRetry() {
        var tries = 0
        try {
            connectWithin(3000, 50, { tries > 0 }) { ++tries; throw NoRouteToHostException("Network is unreachable") }
            fail("stopped flow must fail")
        } catch (_: IOException) { }
        assertEquals(1, tries)
    }

    @Test fun eachAttemptGetsOnlyTheRemainingBudget() {
        val budgets = mutableListOf<Int>()
        try {
            connectWithin(1000, 200, { false }) { budgets += it; throw NoRouteToHostException("unreachable") }
        } catch (_: IOException) { }
        assertTrue(budgets.first() <= 1000)
        assertTrue(budgets.zipWithNext().all { (a, b) -> b < a })
    }
}
