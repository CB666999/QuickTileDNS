package com.rbn.qtsettings.platform.dns

import android.content.Context
import android.net.Uri

internal object DiagnosisDocuments {
    fun write(context: Context, uri: Uri, content: String) {
        val stream = context.contentResolver.openOutputStream(uri) ?: error("No output")
        stream.use { it.write(content.toByteArray(Charsets.UTF_8)) }
    }
}
