package kittoku.osc.brand

import java.text.ParseException
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/**
 * The account bar: full while volume and time are left, shorter as either is
 * used; its length is the smaller of the two (the account ends with whichever
 * runs out first). Colour by what is left: over 50 % green, 20–50 % yellow,
 * 10–20 % orange, 10 % or less red. The Windows app does the same (pvclient.py).
 */
internal object UsageLevel {
    enum class Level { OK, HALF, LOW, CRITICAL }

    /** Fraction left (0..1), or null when the account has neither a volume nor an end. */
    fun leftFraction(limit: Long?, remaining: Long?, start: String?, end: String?, secondsLeft: Long?): Double? {
        val parts = mutableListOf<Double>()
        if (limit != null && limit > 0 && remaining != null) {
            parts += (remaining.toDouble() / limit).coerceIn(0.0, 1.0)
        }
        val total = seconds(start, end)
        if (total != null && total > 0 && secondsLeft != null) {
            parts += (secondsLeft.toDouble() / total).coerceIn(0.0, 1.0)
        }
        return parts.minOrNull()
    }

    fun level(fraction: Double): Level = when {
        fraction > 0.5 -> Level.OK
        fraction > 0.2 -> Level.HALF
        fraction > 0.1 -> Level.LOW
        else -> Level.CRITICAL
    }

    /** Seconds from start to end (umstatus' "yyyy-MM-dd HH:mm:ss", both the router's time). */
    private fun seconds(start: String?, end: String?): Long? {
        if (start.isNullOrBlank() || end.isNullOrBlank()) return null
        val f = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return try {
            val a = f.parse(start) ?: return null
            val b = f.parse(end) ?: return null
            (b.time - a.time) / 1000
        } catch (e: ParseException) {
            null
        }
    }
}
