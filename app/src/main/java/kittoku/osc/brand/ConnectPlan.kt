package kittoku.osc.brand

/** How a connection starts (SstpVpnService.startConnection). */
internal enum class Start {
    /** only SSTP: there is no Linux server in the config */
    SSTP,
    /** SSTP now, Linux tried again in the background (and moved to when it works) */
    SSTP_THEN_LINUX,
    /** the Linux servers first */
    LINUX,
    /** nothing to connect to: a reseller's own server is not there (no SSTP for his users) */
    NONE,
}

internal object ConnectPlan {
    /**
     * [linux] Linux servers of this account's group; [group] the account's
     * server group (a reseller with his own server) or null; [sstpFirst]
     * only SSTP worked on this network last time; [leftSstp] the connection
     * is just leaving SSTP because Linux works again.
     */
    fun start(linux: Int, group: String?, sstpFirst: Boolean, leftSstp: Boolean = false): Start = when {
        linux == 0 && group != null -> Start.NONE
        linux == 0 -> Start.SSTP
        group == null && sstpFirst && !leftSstp -> Start.SSTP_THEN_LINUX
        else -> Start.LINUX
    }

    /** No Linux protocol worked. */
    fun afterLinuxFailed(group: String?): Start = if (group != null) Start.NONE else Start.SSTP_THEN_LINUX
}
