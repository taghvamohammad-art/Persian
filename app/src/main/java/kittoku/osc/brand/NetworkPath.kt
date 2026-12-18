package kittoku.osc.brand

import android.content.Context
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import java.net.Inet4Address

/**
 * Path memory: on a network where no Linux protocol worked last time and the
 * connection ended up on SSTP, the next connect starts SSTP at once (about
 * 2 s) instead of first waiting for every Linux protocol to fail; Linux is
 * tried again shortly after in the background, and when it works the network
 * is forgotten. A remembered network is also forgotten after [TTL_MS].
 * (The same as pvcore's PathMemory on Windows.)
 */
internal object NetworkPath {
    const val TTL_MS = 6 * 60 * 60_000L
    private const val PREFIX = "pv_path_sstp:"

    /**
     * The network's name: the mobile operator (MCC+MNC) on mobile data, the
     * local IPv4 networks (cut to /24 at most) on Wi-Fi or a cable; null
     * when it cannot be told.
     */
    fun key(cellular: Boolean, operator: String?, addresses: List<Pair<String, Int>>): String? {
        if (cellular) return operator?.takeIf { it.isNotBlank() }?.let { "cell:$it" }
        val nets = addresses.mapNotNull { (ip, prefix) -> net24(ip, prefix) }.distinct().sorted()
        return if (nets.isEmpty()) null else "net:" + nets.joinToString(",")
    }

    private fun net24(ip: String, prefix: Int): String? {
        val p = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (p.size != 4 || p.any { it !in 0..255 }) return null
        if (p[0] == 127 || (p[0] == 169 && p[1] == 254)) return null
        val bits = prefix.coerceIn(0, 24)
        val n = (p[0] shl 24) or (p[1] shl 16) or (p[2] shl 8) or p[3]
        val mask = if (bits == 0) 0 else (-1 shl (32 - bits))
        val m = n and mask
        return "${(m ushr 24) and 255}.${(m ushr 16) and 255}.${(m ushr 8) and 255}.${m and 255}/$bits"
    }

    fun sstpFirst(savedAt: Long, now: Long): Boolean =
        savedAt > 0 && now - savedAt < TTL_MS && savedAt <= now + 60_000L

    /** This phone's network now (not this app's own VPN). */
    fun current(context: Context): String? = try {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        val network = cm.allNetworks.firstOrNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@firstOrNull false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
        if (network == null) {
            null
        } else {
            val caps = cm.getNetworkCapabilities(network)
            val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
            val operator = if (cellular) {
                context.getSystemService(TelephonyManager::class.java)?.networkOperator
            } else {
                null
            }
            val addresses = cm.getLinkProperties(network)?.linkAddresses.orEmpty()
                .filter { it.address is Inet4Address }
                .map { (it.address.hostAddress ?: "") to it.prefixLength }
            key(cellular, operator, addresses)
        }
    } catch (_: Exception) {
        null
    }

    fun sstpFirst(prefs: SharedPreferences, key: String?, now: Long = System.currentTimeMillis()): Boolean =
        key != null && sstpFirst(prefs.getLong(PREFIX + key, 0L), now)

    /** What worked on network [key]: [sstp] true = only SSTP did. */
    fun remember(prefs: SharedPreferences, key: String?, sstp: Boolean, now: Long = System.currentTimeMillis()) {
        if (key == null) return
        val edit = prefs.edit()
        if (sstp) edit.putLong(PREFIX + key, now) else edit.remove(PREFIX + key)
        // old networks go
        prefs.all.forEach { (k, v) ->
            if (k.startsWith(PREFIX) && k != PREFIX + key && v is Long && now - v >= TTL_MS) edit.remove(k)
        }
        edit.apply()
    }
}
