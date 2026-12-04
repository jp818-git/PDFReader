package com.example.pdfreader

import android.content.Context
import android.net.Uri

data class Recent(val uri: String, val name: String, val time: Long)

/** Tiny SharedPreferences wrapper: settings, recent files, last-read page per file. */
class Prefs(context: Context) {
    private val sp = context.getSharedPreferences("litepdf", Context.MODE_PRIVATE)

    var keepScreenOn: Boolean
        get() = sp.getBoolean("keep_on", false)
        set(v) { sp.edit().putBoolean("keep_on", v).apply() }

    fun lastPage(uri: Uri): Int = sp.getInt("page:$uri", 0)

    fun saveLastPage(uri: Uri, page: Int) {
        sp.edit().putInt("page:$uri", page).apply()
    }

    fun recents(): List<Recent> =
        (sp.getString("recents", "") ?: "")
            .lines()
            .mapNotNull { line ->
                val p = line.split("\t")
                if (p.size == 3) Recent(p[0], p[1], p[2].toLongOrNull() ?: 0L) else null
            }

    fun addRecent(uri: Uri, name: String) {
        val clean = name.replace("\t", " ").replace("\n", " ")
        val updated = listOf(Recent(uri.toString(), clean, System.currentTimeMillis())) +
            recents().filter { it.uri != uri.toString() }
        write(updated.take(20))
    }

    fun removeRecent(uri: String) = write(recents().filter { it.uri != uri })

    fun clearRecents() = write(emptyList())

    private fun write(list: List<Recent>) {
        sp.edit()
            .putString("recents", list.joinToString("\n") { "${it.uri}\t${it.name}\t${it.time}" })
            .apply()
    }
}
