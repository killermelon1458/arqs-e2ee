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
        assertEquals(2, r.code); assertTrue(r.err.contains("PAIRING_EXPIRED")); assertEquals("PAIRING_EXPIRED", r.json["category"].asString)
        val inv2 = cli("--store", a, "invite").out
        val id2 = cli("--store", b, "inspect", inv2).json["invitation_id"].asString
        assertEquals(0, cli("--store", a, "cancel-invitation", id2).code)
        now -= 60_000 // rollback
        assertEquals(2, cli("--store", a, "invite").code)
    }

    @Test
    fun verifyVectorsNeedsNoStoreAndPassesSpecAndKotlinCorpora() {
        val tv = Paths.get("../../test-vectors/v1").toAbsolutePath().normalize()
        for (d in listOf(tv, tv.resolve("generated/kotlin"))) {
            val r = cli("verify-vectors", d.toString())
            assertEquals(0, r.code, r.out.take(2000))
            assertEquals(0, r.json["failed"].asInt)
            assertTrue(r.json["passed"].asInt > 90)
            for (k in listOf("files", "skipped", "failures")) assertTrue(r.json[k].isJsonArray, k)
        }
        assertTrue(cli("verify-vectors", tv.toString()).json["skipped"].asJsonArray.any { it.asString == "cddl-instances/" })
    }

    @Test
    fun revision2OutputsExitCodesAndClockAcknowledgment(@TempDir d: Path) {
        val a = d.resolve("a").toString(); val b = d.resolve("b").toString()
        val aid = cli("--store", a, "init", "--context", "ctx").json["identity_id"].asString
        val bid = cli("--store", b, "init", "--context", "ctx").json["identity_id"].asString
        // cancel: PENDING -> CANCELLED; again / unknown -> exit 2 with failure JSON
        val inv0 = cli("--store", a, "invite").out
        val id0 = cli("--store", b, "inspect", inv0).json["invitation_id"].asString
        val c1 = cli("--store", a, "cancel-invitation", id0)
        assertEquals(0, c1.code); assertEquals("CANCELLED", c1.json["state"].asString); assertEquals(id0, c1.json["invitation_id"].asString)
        val c2 = cli("--store", a, "cancel-invitation", id0)
        assertEquals(2, c2.code); assertEquals("PERMANENT_REJECT", c2.json["outcome"].asString); assertEquals("PAIRING_CANCELLED", c2.json["category"].asString)
        assertEquals("UNKNOWN_INVITATION", cli("--store", a, "cancel-invitation", "00".repeat(32)).json["category"].asString)
        // pairing; peers enums
        val inv = cli("--store", a, "invite").out
        val resp = cli("--store", b, "accept", inv, "--approve", aid).out
        val rel = cli("--store", a, "complete", resp, "--approve", bid).json["relationship_id"].asString
        val pa = cli("--store", a, "peers").json["relationships"].asJsonArray[0].asJsonObject
        val pb = cli("--store", b, "peers").json["relationships"].asJsonArray[0].asJsonObject
        assertEquals("initiator", pa["role"].asString); assertEquals("responder", pb["role"].asString); assertEquals("ACTIVE", pa["state"].asString)
        // relocatable store: a directory copy is an independent equivalent store
        val copy = d.resolve("b-copy"); copyDir(Paths.get(b), copy)
        assertEquals(bid, cli("--store", copy.toString(), "identity").json["identity_id"].asString)
        // seal failure -> exit 2 with failure JSON
        val big = d.resolve("big.bin"); Files.write(big, ByteArray(1_048_577))
        val sf = cli("--store", a, "seal", rel, big.toString(), d.resolve("x").toString())
        assertEquals(2, sf.code); assertEquals("PAYLOAD_TOO_LARGE", sf.json["category"].asString)
        val unk = cli("--store", a, "seal", "11".repeat(32), big.toString(), d.resolve("x").toString())
        assertEquals(2, unk.code); assertEquals("PERMANENT_REJECT", unk.json["outcome"].asString)
        // open: category null for ACCEPTED; copy store accepts independently
        val pin = d.resolve("p"); Files.write(pin, byteArrayOf(1)); val env = d.resolve("e")
        cli("--store", a, "seal", rel, pin.toString(), env.toString())
        val o1 = cli("--store", b, "open", env.toString(), d.resolve("o1").toString())
        assertTrue(o1.json["category"].isJsonNull); assertEquals(aid, o1.json["sender_identity_id"].asString)
        assertEquals("ACCEPTED", cli("--store", copy.toString(), "open", env.toString(), d.resolve("o2").toString()).json["outcome"].asString)
        val dup = cli("--store", b, "open", env.toString(), d.resolve("o3").toString())
        assertEquals("DUPLICATE", dup.json["outcome"].asString); assertTrue(dup.json["category"].isJsonNull); assertTrue(dup.json.has("message_id"))
        // revoke idempotent; unknown -> 2
        val r1 = cli("--store", b, "revoke", rel); val r2 = cli("--store", b, "revoke", rel)
        assertEquals(0, r2.code); assertEquals(r1.out, r2.out); assertEquals("REVOKED", r2.json["state"].asString)
        assertEquals(2, cli("--store", b, "revoke", "22".repeat(32)).code)
        // clock rollback: invite blocked (exit 2, CLOCK_UNRELIABLE) until acknowledge-clock
        cli("--store", a, "invite")
        now -= 60_000
        val blocked = cli("--store", a, "invite")
        assertEquals(2, blocked.code); assertEquals("CLOCK_UNRELIABLE", blocked.json["category"].asString)
        val ack = cli("--store", a, "acknowledge-clock")
        assertEquals(0, ack.code); assertTrue(ack.json["ok"].asBoolean)
        assertEquals(0, ack.json["retired_invitations"].asInt) // detection already retired the pending one
        assertEquals(0, cli("--store", a, "invite").code)
        // inspect failure shape
        val bad = cli("--store", b, "inspect", inv + "=")
        assertEquals(2, bad.code); assertFalse(bad.json["valid"].asBoolean); assertEquals("PERMANENT_REJECT", bad.json["outcome"].asString)
    }

    private fun copyDir(from: Path, to: Path) {
        Files.walk(from).use { s -> s.forEach { p -> val t = to.resolve(from.relativize(p).toString()); if (Files.isDirectory(p)) Files.createDirectories(t) else Files.copy(p, t) } }
    }
}
