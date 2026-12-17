package kittoku.osc.brand

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test

class ServerGroupsTest {
    private fun s(text: String): JsonObject = Json.parseToJsonElement(text).jsonObject
    private val servers = listOf(
        s("""{"name":"de1","host":"1.1.1.1"}"""),
        s("""{"name":"r12","host":"2.2.2.2","group":"g6a306d285ca949c3"}"""),
        s("""{"name":"r7","host":"3.3.3.3","group":"gaaaa"}"""),
    )

    private fun names(l: List<JsonObject>) = l.map { it["name"]!!.jsonPrimitive.content }

    @Test fun sharedUsersSkipOwnServers() = assertEquals(listOf("de1"), names(ServerGroups.pick(servers, null)))

    @Test fun ownServerOnly() =
        assertEquals(listOf("r12"), names(ServerGroups.pick(servers, "g6a306d285ca949c3")))

    @Test fun groupWithoutServer() = assertEquals(emptyList<String>(), names(ServerGroups.pick(servers, "gnone")))
}
