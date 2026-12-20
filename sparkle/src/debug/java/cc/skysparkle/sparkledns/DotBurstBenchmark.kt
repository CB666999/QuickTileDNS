package cc.skysparkle.sparkledns

import android.os.SystemClock
import java.io.IOException
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Debug-only, emulator instrumentation. No overrides or hooks in the release build. */
object DotBurstBenchmark {
    private const val count = 200

    fun run(lanes: Int) {
        require(lanes == 24 || lanes == 32)
        val baseline = createDnsExecutor(false)
        val gate = CountDownLatch(1)
        var rejected = 0
        try {
            baseline.maximumPoolSize = lanes
            baseline.corePoolSize = lanes
            repeat(count) {
                try { baseline.execute { gate.await(10, TimeUnit.SECONDS) } }
                catch (_: RejectedExecutionException) { rejected++ }
            }
            android.util.Log.i("QtBurst", "QtBurst lanes=$lanes queue=$DOT_QUEUE_CAPACITY heldWorkers=true rejected=$rejected")
            check(rejected == 0) { "A 200-request burst must fit" }
        } finally {
            gate.countDown()
            baseline.shutdown()
            check(baseline.awaitTermination(10, TimeUnit.SECONDS))
        }

        // Equal queue capacity for both arms. Never change the production executor.
        val pool = ThreadPoolExecutor(lanes, lanes, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue<Runnable>(DOT_QUEUE_CAPACITY))
        val host = "abc123.dns.nextdns.io"
        val protect: (Socket) -> Boolean = { DohVpnService.protectUpdate(it) }
        val bootstrapCalls = AtomicInteger()
        val quad = DotBootstrap(protect)
        val lookup = DotTransport("dns.quad9.net", protect,
            { quad.resolve("dns.quad9.net", it) }, laneCount = 1)
        val bootstrap = DotBootstrap(protect) { q, left ->
            if (bootstrapCalls.incrementAndGet() == 1) throw IOException("Injected bootstrap read failure")
            lookup.query(q, left)
        }
        val opens = AtomicInteger()
        val dot = DotTransport(host, { opens.incrementAndGet(); protect(it) },
            { bootstrap.resolve(host, it) }, laneCount = lanes)
        val retries = AtomicInteger()
        val transport = object : Transport by dot {
            override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray {
                retries.incrementAndGet()
                return dot.retryQuery(message, timeoutMs)
            }
        }
        var failed = 0
        try {
            // Start the first wave as core workers, just like the service.
            for (mode in listOf("bootstrapIO", "reuse", "disconnect")) {
                // Cacheable public test name limits recursive traffic. Each request
                // still traverses authenticated DoT with its own transaction ID.
                val requests = List(count) { id ->
                    DnsMessage.buildQuery("example.org").apply {
                        this[0] = (id ushr 8).toByte()
                        this[1] = id.toByte()
                    }
                }
                val waits = LongArray(count)
                val elapsed = LongArray(count)
                val errors = arrayOfNulls<String>(count)
                val started = AtomicLong()
                val ready = CountDownLatch(lanes)
                val release = CountDownLatch(1)
                val done = CountDownLatch(count)
                val completed = AtomicInteger()
                val before = opens.get()
                val initialRetries = retries.get()
                for ((id, query) in requests.withIndex()) pool.execute {
                    ready.countDown()
                    try {
                        check(release.await(10, TimeUnit.SECONDS))
                        val now = SystemClock.elapsedRealtime()
                        waits[id] = now - started.get()
                        val answer = queryDohWithBudget(transport, query, remainingDohBudget(started.get(), now),
                            SystemClock::elapsedRealtime, { false })
                        check(u16(answer, 0) == id && DnsMessage.question(answer) == DnsMessage.question(query))
                        check(DnsMessage.rcode(answer) == 0 && u16(answer, 6) > 0)
                    } catch (e: Exception) {
                        errors[id] = e.javaClass.simpleName
                    } finally {
                        elapsed[id] = SystemClock.elapsedRealtime() - started.get()
                        if (completed.incrementAndGet() == 50 && mode == "disconnect") dot.networkLost()
                        done.countDown()
                    }
                }
                check(ready.await(10, TimeUnit.SECONDS))
                started.set(SystemClock.elapsedRealtime())
                release.countDown()
                check(done.await(15, TimeUnit.SECONDS))
                waits.sort()
                elapsed.sort()
                val failures = errors.filterNotNull()
                failed += failures.size
                val summary = "QtBurst lanes=$lanes scenario=$mode total=$count failures=${failures.size} " +
                    "queueP50=${waits[99]} queueP95=${waits[189]} queueMax=${waits.last()} " +
                    "overOrAt300=${waits.count { it >= 300 }} totalMax=${elapsed.last()} " +
                    "newSockets=${opens.get()-before} retries=${retries.get()-initialRetries} " +
                    "bootstrapCalls=${bootstrapCalls.get()} errors=${failures.groupingBy { it }.eachCount()}"
                android.util.Log.i("QtBurst", summary)
                check(bootstrapCalls.get() >= 2)
                if (mode == "reuse") check(opens.get() - before < count)
            }
            check(failed == 0) { "DNS errors in burst comparison: $failed" }
        } finally {
            pool.shutdownNow()
            dot.shutdown()
            bootstrap.shutdown()
            lookup.shutdown()
            quad.shutdown()
        }
    }
}
