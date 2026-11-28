package kittoku.osc.brand

import java.util.concurrent.atomic.AtomicLong


/**
 * Traffic and duration of the current connection, shown in the ongoing
 * notification. Reset when the user connects; kept across automatic
 * reconnects so the numbers describe the user's whole session.
 */
internal object SessionTraffic {
    internal val downloaded = AtomicLong(0)
    internal val uploaded = AtomicLong(0)

    /** Linux tunnels: this app's bytes on the phone's real network (overhead and checks included), for diagnostics */
    internal val rawDownloaded = AtomicLong(0)
    internal val rawUploaded = AtomicLong(0)

    /** wall-clock ms when the tunnel first came up in this session, 0 = not yet */
    @Volatile internal var connectedSince = 0L

    /** protocol of the tunnel in use ("Reality", "SSTP", ...), "" = not connected */
    @Volatile internal var protocol = ""

    /** rejected logins while reconnecting; reset when the tunnel comes up */
    @Volatile internal var authFailures = 0

    internal fun reset() {
        authFailures = 0
        downloaded.set(0)
        uploaded.set(0)
        rawDownloaded.set(0)
        rawUploaded.set(0)
        connectedSince = 0L
        protocol = ""
    }
}
