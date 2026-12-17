package kittoku.osc.brand

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive

/**
 * A reseller with a server of his own: its entry in the config carries a
 * "group" (a hash of the reseller), and umstatus gives each of his users the
 * same value. His users use only servers of their group; everyone else uses
 * only servers without a group.
 */
internal object ServerGroups {
    fun pick(servers: List<JsonObject>, group: String?): List<JsonObject> =
        servers.filter { s -> runCatching { s["group"]?.jsonPrimitive?.contentOrNull }.getOrNull() == group }
}
