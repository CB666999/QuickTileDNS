package com.rbn.qtsettings.platform

import android.content.SharedPreferences
import cc.skysparkle.sparkledns.commitChecked
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Test

class PreferenceCommitTest {
    @Test fun synchronousCommitPropagatesDiskFailureInsteadOfReportingSuccess() {
        for (ok in listOf(false, true)) {
            val calls = mutableListOf<String>()
            val editor = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SharedPreferences.Editor::class.java)) {
                    proxy, method, _ ->
                calls += method.name
                when (method.name) {
                    "clear" -> proxy
                    "commit" -> ok
                    else -> error("Unexpected call: " + method.name)
                }
            } as SharedPreferences.Editor
            val store = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SharedPreferences::class.java)) {
                    _, method, _ ->
                check(method.name == "edit")
                editor
            } as SharedPreferences
            assertEquals(ok, store.commitChecked { clear() })
            assertEquals(listOf("clear", "commit"), calls)
        }
    }
}
