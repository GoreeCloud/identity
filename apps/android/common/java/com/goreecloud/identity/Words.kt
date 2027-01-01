// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

// Words that both apps use.

private fun day(at: Long, zone: ZoneId): LocalDate = Instant.ofEpochMilli(at).atZone(zone).toLocalDate()
internal fun dayName(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()): String {
    val then = day(at, zone); val today = day(now, zone)
    return when {
        then == today -> "Today"
        then == today.minusDays(1) -> "Yesterday"
        else -> then.format(DateTimeFormatter.ofPattern(if (then.year == today.year) "MMMM d" else "MMMM d, yyyy", Locale.ENGLISH))
    }
}
internal fun clock(at: Long, zone: ZoneId = ZoneId.systemDefault(), full: Boolean = false): String =
    Instant.ofEpochMilli(at).atZone(zone).format(DateTimeFormatter.ofPattern(if (full) "HH:mm" else "h:mm a", Locale.ENGLISH))
internal fun String.small() = replaceFirstChar { it.lowercaseChar() }
internal fun since(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()) = dayName(at, now, zone).let { if (it == "Today" || it == "Yesterday") it.small() else it }
internal fun listed(names: List<String>) = if (names.size < 2) names.joinToString("") else names.dropLast(1).joinToString(", ") + " and " + names.last()
internal fun counted(n: Int) = listOf("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine").getOrElse(n) { n.toString() }
internal fun initials(name: String): String {
    val words = name.split(Regex("[\\s.@_-]+")).filter { w -> w.any { it.isLetterOrDigit() } }
    return (if (words.size > 1) listOf(words.first(), words.last()) else words).joinToString("") { w -> w.first { it.isLetterOrDigit() }.toString() }.uppercase(Locale.ROOT).ifEmpty { "?" }
}
