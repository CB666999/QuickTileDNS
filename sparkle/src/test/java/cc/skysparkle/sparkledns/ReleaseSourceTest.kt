package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class ReleaseSourceTest {
    @Test fun onlyAnExplicitRepositoryIdentifierIsAllowed() {
        assertTrue(ReleaseSource.isValidRepository("example/updates"))
        for (invalid in listOf("", "https://github.com/example/updates", "example/../updates",
            "example/..", "example/.", "example/updates?ref=main", "example/updates#token",
            "example/updates/extra", "example@host/updates", "example/%2e%2e")) {
            assertFalse(invalid, ReleaseSource.isValidRepository(invalid))
        }
    }
}
