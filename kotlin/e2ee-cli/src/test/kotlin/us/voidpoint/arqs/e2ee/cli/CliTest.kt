package us.voidpoint.arqs.e2ee.cli

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

class CliTest {
    private class Res(val code: Int, val out: String, val err: String) {
        val json: JsonObject get() = JsonParser.parseString(out).asJsonObject
    }

    private var now = 1_800_000_000_000L

    private fun cli(vararg args: String): Res {
        val o = ByteArrayOutputStream(); val e = ByteArrayOutputStream()
        val code = Cli(PrintStream(o, true), PrintStream(e, true), mapOf("ARQS_E2EE_TEST_NOW_EPOCH_MS" to now.toString())).run(arrayOf(*args))
        return Res(code, o.toString().trim(), e.toString().trim())
    }

    @Test
    fun fullContractFlow(@TempDir d: Path) {
        val a = d.resolve("a").toString(); val b = d.resolve("b").toString()
        assertEquals(1, cli("--store", a, "identity").code) // missing store
        val ia = cli("--store", a, "init", "--context", "com.example.chat"); assertEquals(0, ia.code)
        assertEquals(1, cli("--store", a, "init", "--context", "com.example.chat").code) // exists
        val ib = cli("--store", b, "init", "--context", "com.example.chat")
        assertEquals(ia.out, cli("--store", a, "identity").out)
        assertTrue(Files.exists(Paths.get(a, "TEST-ONLY-INSECURE")))
        val aid = ia.json["identity_id"].asString; val bid = ib.json["identity_id"].asString
        val inv = cli("--store", a, "invite", "--lifetime-seconds", "60").out
        assertTrue(inv.startsWith("e2ee1:"))
        val insp = cli("--store", b, "inspect", inv)
        assertEquals("invitation", insp.json["kind"].asString); assertEquals(aid, insp.json["identity_id"].asString)
        assertEquals(2, cli("--store", b, "accept", inv, "--approve", bid).code) // wrong approval
        val resp = cli("--store", b, "accept", inv, "--approve", aid); assertEquals(0, resp.code)
        assertEquals(resp.out, cli("--store", b, "accept", inv, "--approve", aid).out)
        val done = cli("--store", a, "complete", resp.out, "--approve", bid); assertEquals(0, done.code, done.err)
        val rel = done.json["relationship_id"].asString
        assertEquals(rel, cli("--store", b, "peers").json["relationships"].asJsonArray[0].asJsonObject["relationship_id"].asString)
        val pin = d.resolve("p.bin"); Files.write(pin, byteArrayOf(0, 1, 2, 3, -1))
        val env = d.resolve("e.bin"); val out = d.resolve("o.bin")
        val sealed = cli("--store", a, "seal", rel, pin.toString(), env.toString()); assertEquals(0, sealed.code)
        val op = cli("--store", b, "open", env.toString(), out.toString())
        assertEquals("ACCEPTED", op.json["outcome"].asString); assertEquals(sealed.json["message_id"].asString, op.json["message_id"].asString)
        assertTrue(Files.readAllBytes(out).contentEquals(byteArrayOf(0, 1, 2, 3, -1)))
        Files.delete(out)
        val dup = cli("--store", b, "open", env.toString(), out.toString())
        assertEquals(0, dup.code); assertEquals("DUPLICATE", dup.json["outcome"].asString); assertFalse(Files.exists(out))
        val wrong = cli("--store", a, "open", env.toString(), out.toString())
        assertEquals(2, wrong.code); assertEquals("PERMANENT_REJECT", wrong.json["outcome"].asString); assertFalse(wrong.json.has("message_id"))
        assertEquals(0, cli("--store", b, "revoke", rel).code)
        assertEquals("PEER_REVOKED", cli("--store", b, "open", env.toString(), out.toString()).json["category"].asString)
        // never prints secrets: the private key bytes never appear in outputs
        assertFalse(op.out.contains("x25519_private"))
    }

    @Test
    fun expiryViaTestClockAndCancel(@TempDir d: Path) {
        val a = d.resolve("a").toString(); val b = d.resolve("b").toString()
        cli("--store", a, "init", "--context", "ctx"); val bid = cli("--store", b, "init", "--context", "ctx").json["identity_id"].asString
        val aid = cli("--store", a, "identity").json["identity_id"].asString
        val inv = cli("--store", a, "invite", "--lifetime-seconds", "10").out
        val resp = cli("--store", b, "accept", inv, "--approve", aid).out
        now += 10_000
        val r = cli("--store", a, "complete", resp, "--approve", bid)
        assertEquals(2, r.code); assertTrue(r.err.contains("PAIRING_EXPIRED"))
        val inv2 = cli("--store", a, "invite").out
        val id2 = cli("--store", b, "inspect", inv2).json["invitation_id"].asString
        assertEquals(0, cli("--store", a, "cancel-invitation", id2).code)
        now -= 60_000 // rollback
        assertEquals(2, cli("--store", a, "invite").code)
    }

    @Test
    fun verifyVectorsOnCommittedFixtures() {
        val r = cli("--store", "unused", "verify-vectors", Paths.get("fixtures").toAbsolutePath().toString())
        assertEquals(0, r.code, r.out)
        assertTrue(r.json["passed"].asInt > 80)
        assertEquals(0, r.json["failed"].asInt)
    }
}
