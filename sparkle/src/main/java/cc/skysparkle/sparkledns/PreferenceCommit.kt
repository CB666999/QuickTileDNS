package cc.skysparkle.sparkledns

import android.content.SharedPreferences

// KTX edit(commit = true) drops the Boolean result. Losing ownership or a
// credential change across process death must be reported to the caller.
@android.annotation.SuppressLint("UseKtx")
inline fun SharedPreferences.commitChecked(change: SharedPreferences.Editor.() -> Unit): Boolean =
    edit().apply(change).commit()
