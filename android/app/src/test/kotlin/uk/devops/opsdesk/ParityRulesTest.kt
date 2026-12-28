package uk.devops.opsdesk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ParityRulesTest {
    @Test
    fun `status ignores wrong shapes`() {
        val status = ParityLogic.status(
            JSONObject(
                """{"version":"x","server_name":"a\u0000b","health":{"state":["down"]},
                  "exits":{"nodes":[{"name":17,"lost":"90"},{"name":"oslo","lost":90}]},"missing":{}}""",
            ),
        )
        assertEquals("ab", status.name)
        assertFalse(status.down)
        assertEquals(setOf("oslo"), status.lostExits)
    }

    @Test
    fun `missing arrays with wrong entries become no false names`() {
        assertEquals(setOf("exits"), ParityLogic.status(JSONObject("""{"missing":["exits",17,null,{"bad":true}]}""")).missing)
    }
}
