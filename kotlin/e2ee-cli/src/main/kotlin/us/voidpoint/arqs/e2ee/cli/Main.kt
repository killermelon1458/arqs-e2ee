package us.voidpoint.arqs.e2ee.cli

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.IdentityId
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.InvitationId
import us.voidpoint.arqs.e2ee.MonotonicTime
import us.voidpoint.arqs.e2ee.OpenResult
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.testing.Fixtures
import us.voidpoint.arqs.e2ee.testing.FileSecurityStore
import us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector
import java.io.IOException
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import kotlin.system.exitProcess

/**
 * TEST-ONLY interoperability CLI implementing docs/INTEROP_CLI.md. Uses an explicitly insecure file
 * store ([FileSecurityStore], marker `TEST-ONLY-INSECURE`). Never prints private keys or plaintext.
 */
fun main(args: Array<String>) {
    exitProcess(Cli(System.out, System.err, System.getenv()).run(args))
}

class Cli(private val out: PrintStream, private val err: PrintStream, private val env: Map<String, String>) {
    private class Usage(msg: String) : Exception(msg)
    private class Reject(val category: ErrorCategory) : Exception(category.name)

    private val gson = GsonBuilder().disableHtmlEscaping().serializeNulls().create()

    private fun json(o: JsonObject) = out.println(gson.toJson(o))

    private fun clock(): E2eeClock {
        val fixed = env["ARQS_E2EE_TEST_NOW_EPOCH_MS"] ?: return E2eeClock.system()
        val ms = fixed.toLongOrNull() ?: throw Usage("ARQS_E2EE_TEST_NOW_EPOCH_MS must be an integer")
        // Test-only wall clock; a CLI process has no monotonic domain shared with other invocations.
        return object : E2eeClock {
            override fun wallMillis() = ms
            override fun monotonic(): MonotonicTime? = null
        }
    }

    private val config = E2eeConfig.defaults()
    private val protector = InsecureTestKeyProtector()

    fun run(argv: Array<String>): Int = try {
        val args = argv.toMutableList()
        val store = takeOption(args, "--store") ?: throw Usage("--store DIR is required")
        val cmd = args.removeFirstOrNull() ?: throw Usage("missing command")
        dispatch(cmd, Paths.get(store), args)
    } catch (e: Usage) {
        err.println("usage error: " + e.message); 1
    } catch (e: Reject) {
        err.println("rejected: " + e.category); 2
    } catch (e: E2eeException) {
        err.println("rejected: " + e.category); if (e.isTransient) 1 else 2
    } catch (e: Exception) {
        err.println("internal error: " + e.javaClass.simpleName); 1
    }

    private fun takeOption(args: MutableList<String>, name: String): String? {
        val i = args.indexOf(name)
        if (i < 0) return null
        if (i + 1 >= args.size) throw Usage("$name needs a value")
        val v = args[i + 1]; args.removeAt(i + 1); args.removeAt(i); return v
    }

    private fun noMore(args: List<String>) { if (args.isNotEmpty()) throw Usage("unexpected arguments: " + args.size) }

    private fun load(dir: Path): E2ee {
        val store = try { FileSecurityStore.open(dir) } catch (e: IOException) { throw Usage("no store at path (run init first)") }
        return E2ee.load(store, protector, config, clock())
    }

    private fun identityJson(e: E2ee) = JsonObject().apply {
        addProperty("identity_id", e.identityId.toHex())
        addProperty("x25519_public", hex(e.publicIdentity.x25519PublicKey()))
        addProperty("ed25519_public", hex(e.publicIdentity.ed25519PublicKey()))
        addProperty("context", e.context.value)
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun idArg(args: MutableList<String>, what: String): String = args.removeFirstOrNull() ?: throw Usage("missing $what")

    private fun <T> parseId(s: String, f: (String) -> T): T = try { f(s) } catch (e: E2eeException) { throw Usage("malformed identifier") }

    private fun dispatch(cmd: String, dir: Path, args: MutableList<String>): Int {
        when (cmd) {
            "init" -> {
                val ctx = takeOption(args, "--context") ?: throw Usage("--context required"); noMore(args)
                if (FileSecurityStore.exists(dir)) throw Usage("store already exists")
                val c = try { ApplicationContext.of(ctx) } catch (e: E2eeException) { throw Usage("invalid context") }
                val e = E2ee.initialize(FileSecurityStore.create(dir), protector, c, config, clock())
                json(identityJson(e))
            }
            "identity" -> { noMore(args); json(identityJson(load(dir))) }
            "invite" -> {
                val lt = takeOption(args, "--lifetime-seconds"); noMore(args)
                val e = load(dir)
                val inv = if (lt == null) e.createInvitation() else {
                    val s = lt.toLongOrNull()?.takeIf { it > 0 } ?: throw Usage("--lifetime-seconds must be a positive integer")
                    val ms = try { Math.multiplyExact(s, 1000L) } catch (x: ArithmeticException) { throw Usage("lifetime overflows") }
                    e.createInvitation(ms)
                }
                out.println(inv.text())
            }
            "cancel-invitation" -> {
                val id = parseId(idArg(args, "INVITATION_ID_HEX"), InvitationId::fromHex); noMore(args)
                load(dir).cancelInvitation(id)
                json(JsonObject().apply { addProperty("invitation_id", id.toHex()); addProperty("state", "CANCELLED") })
            }
            "inspect" -> {
                val text = idArg(args, "TEXT"); noMore(args)
                val e = load(dir)
                return try {
                    val i = e.inspect(text)
                    json(JsonObject().apply {
                        addProperty("kind", if (i is InspectedInvitation) "invitation" else "response")
                        addProperty("valid", true)
                        addProperty("identity_id", i.peerIdentityId.toHex())
                        addProperty("invitation_id", if (i is InspectedInvitation) i.invitationId.toHex() else (i as InspectedResponse).invitationId.toHex())
                        addProperty("context", i.context.value)
                    })
                    0
                } catch (x: E2eeException) {
                    json(JsonObject().apply { addProperty("valid", false); addProperty("category", x.category.name) })
                    2
                }
            }
            "accept" -> {
                val approve = parseId(takeOption(args, "--approve") ?: throw Usage("--approve required"), IdentityId::fromHex)
                val replace = takeOption(args, "--replace")?.let { parseId(it, RelationshipId::fromHex) }
                val text = idArg(args, "TEXT"); noMore(args)
                val e = load(dir)
                val i = e.inspect(text) as? InspectedInvitation ?: throw Reject(ErrorCategory.INVALID_ARTIFACT)
                val ap = if (replace == null) PairingApproval.of(approve) else PairingApproval.replacing(approve, replace)
                out.println(e.acceptInvitation(i, ap).responseText())
            }
            "complete" -> {
                val approve = parseId(takeOption(args, "--approve") ?: throw Usage("--approve required"), IdentityId::fromHex)
                val replace = takeOption(args, "--replace")?.let { parseId(it, RelationshipId::fromHex) }
                val text = idArg(args, "TEXT"); noMore(args)
                val e = load(dir)
                val i = e.inspect(text) as? InspectedResponse ?: throw Reject(ErrorCategory.INVALID_ARTIFACT)
                val ap = if (replace == null) PairingApproval.of(approve) else PairingApproval.replacing(approve, replace)
                val done = e.completePairing(i, ap)
                json(JsonObject().apply {
                    addProperty("relationship_id", done.relationshipId.toHex())
                    addProperty("peer_identity_id", done.peerIdentityId.toHex())
                })
            }
            "peers" -> {
                noMore(args)
                val arr = JsonArray()
                for (r in load(dir).relationships()) arr.add(JsonObject().apply {
                    addProperty("relationship_id", r.relationshipId.toHex())
                    addProperty("peer_identity_id", r.peerIdentityId.toHex())
                    addProperty("state", r.state.name)
                    addProperty("role", r.role.name)
                })
                json(JsonObject().apply { add("relationships", arr) })
            }
            "revoke" -> {
                val id = parseId(idArg(args, "RELATIONSHIP_ID_HEX"), RelationshipId::fromHex); noMore(args)
                load(dir).revokeRelationship(id)
                json(JsonObject().apply { addProperty("relationship_id", id.toHex()); addProperty("state", "REVOKED") })
            }
            "seal" -> {
                val id = parseId(idArg(args, "RELATIONSHIP_ID_HEX"), RelationshipId::fromHex)
                val inF = Paths.get(idArg(args, "IN_FILE")); val outF = Paths.get(idArg(args, "OUT_FILE")); noMore(args)
                val e = load(dir)
                if (Files.size(inF) > config.maxPayloadBytes) throw Reject(ErrorCategory.PAYLOAD_TOO_LARGE)
                val s = e.seal(id, Files.readAllBytes(inF))
                Files.write(outF, s.envelopeBytes())
                json(JsonObject().apply { addProperty("message_id", s.messageId.toHex()) })
            }
            "open" -> {
                val inF = Paths.get(idArg(args, "IN_FILE")); val outF = Paths.get(idArg(args, "OUT_FILE")); noMore(args)
                return open(load(dir), inF, outF)
            }
            "verify-vectors" -> {
                val d = Paths.get(idArg(args, "DIR")); noMore(args)
                return verifyVectors(d)
            }
            else -> throw Usage("unknown command")
        }
        return 0
    }

    private fun open(e: E2ee, inF: Path, outF: Path): Int {
        // Bound the untrusted input before reading it.
        if (Files.size(inF) > config.maxEnvelopeBytes) {
            return report(ReceiveOutcome.PERMANENT_REJECT, ErrorCategory.PAYLOAD_TOO_LARGE, null)
        }
        val r = e.open(Files.readAllBytes(inF))
        if (r.status != OpenResult.Status.VERIFIED) return report(r.outcome!!, r.category, null)
        val v = r.verifiedMessage!!
        val tmp = outF.resolveSibling(outF.fileName.toString() + ".e2ee-tmp")
        // The test "inbox" is OUT_FILE: written inside the acceptance transaction to a temp file and
        // moved into place only after commit (a crash in between can lose the file; test tool only).
        val a = e.acceptVerified(v) { _, m -> Files.write(tmp, m.payload()) }
        return if (a.outcome == ReceiveOutcome.ACCEPTED) {
            Files.move(tmp, outF, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            report(a.outcome, a.category, v)
        } else {
            Files.deleteIfExists(tmp)
            report(a.outcome, a.category, if (a.outcome == ReceiveOutcome.DUPLICATE || a.category == ErrorCategory.MESSAGE_ID_CONFLICT) v else null)
        }
    }

    private fun report(outcome: ReceiveOutcome, category: ErrorCategory?, v: us.voidpoint.arqs.e2ee.VerifiedMessage?): Int {
        json(JsonObject().apply {
            addProperty("outcome", outcome.name)
            if (category == null) add("category", JsonNull.INSTANCE) else addProperty("category", category.name)
            if (v != null) {
                addProperty("relationship_id", v.relationshipId.toHex())
                addProperty("sender_identity_id", v.senderIdentityId.toHex())
                addProperty("message_id", v.messageId.toHex())
            }
        })
        return if (outcome == ReceiveOutcome.ACCEPTED || outcome == ReceiveOutcome.DUPLICATE) 0
        else if (outcome == ReceiveOutcome.TRANSIENT) 1 else 2
    }

    private fun verifyVectors(dir: Path): Int {
        if (!Files.isDirectory(dir)) throw Usage("not a directory")
        val files = Files.walk(dir).use { s -> s.filter { Files.isRegularFile(it) && it.toString().endsWith(".json") }.sorted().toList() }
        var passed = 0
        val failures = JsonArray(); val skipped = JsonArray(); val checked = JsonArray()
        for (f in files) {
            val text = String(Files.readAllBytes(f), Charsets.UTF_8)
            if (!text.contains("\"" + Fixtures.FORMAT + "\"")) { skipped.add(dir.relativize(f).toString()); continue }
            val rep = Fixtures.verify(text)
            checked.add(dir.relativize(f).toString())
            passed += rep.passed
            for (x in rep.failures) failures.add(dir.relativize(f).toString() + ": " + x)
        }
        val ok = checked.size() > 0 && failures.size() == 0
        json(JsonObject().apply {
            addProperty("ok", ok); addProperty("format", Fixtures.FORMAT)
            add("files", checked); add("skipped", skipped)
            addProperty("passed", passed); addProperty("failed", failures.size()); add("failures", failures)
        })
        return if (ok) 0 else 2
    }
}
