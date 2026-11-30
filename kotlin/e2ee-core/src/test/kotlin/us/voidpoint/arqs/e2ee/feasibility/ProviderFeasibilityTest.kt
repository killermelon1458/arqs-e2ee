package us.voidpoint.arqs.e2ee.feasibility

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.hybrid.internal.HpkeContext
import com.google.crypto.tink.hybrid.internal.HpkeKemPrivateKey
import com.google.crypto.tink.hybrid.internal.HpkePrimitiveFactory
import com.google.crypto.tink.signature.Ed25519Parameters
import com.google.crypto.tink.signature.Ed25519PrivateKey
import com.google.crypto.tink.signature.Ed25519PublicKey
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.EdECPoint
import java.security.spec.EdECPublicKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPrivateKeySpec
import java.security.spec.XECPublicKeySpec
import javax.crypto.KeyAgreement

/**
 * Phase-1 provider feasibility experiments (docs/feasibility/kotlin.md).
 *
 * These tests deliberately touch provider-internal classes (Tink `hybrid.internal`) to check
 * primitive correctness against published vectors. That is test-only; production code uses
 * the public Tink keyset API only. Matrix outputs are printed with prefix `FEAS|` and copied
 * into the feasibility report.
 */
@Tag("feasibility")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ProviderFeasibilityTest {

    @BeforeAll
    fun register() {
        HybridConfig.register()
        SignatureConfig.register()
    }

    private val hpkeParams: HpkeParameters = HpkeParameters.builder()
        .setVariant(HpkeParameters.Variant.NO_PREFIX)
        .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
        .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
        .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
        .build()

    private fun json(name: String) =
        JsonParser.parseString(javaClass.getResource("/vectors/$name")!!.readText())

    private fun tinkPublic(pk: ByteArray) = HpkePublicKey.create(hpkeParams, Bytes.copyFrom(pk), null)
    private fun tinkPrivate(sk: ByteArray, pk: ByteArray) =
        HpkePrivateKey.create(tinkPublic(pk), SecretBytes.copyFrom(sk, InsecureSecretKeyAccess.get()))

    private fun publicHybridEncrypt(pk: ByteArray): HybridEncrypt =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(tinkPublic(pk)).withRandomId().makePrimary())
            .build().getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)

    private fun publicHybridDecrypt(sk: ByteArray, pk: ByteArray): HybridDecrypt =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(tinkPrivate(sk, pk)).withRandomId().makePrimary())
            .build().getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)

    private fun internalRecipientContext(enc: ByteArray, sk: ByteArray, pk: ByteArray, info: ByteArray): HpkeContext =
        HpkeContext.createRecipientContext(
            enc,
            HpkeKemPrivateKey(Bytes.copyFrom(sk), Bytes.copyFrom(pk)),
            HpkePrimitiveFactory.createKem(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256),
            HpkePrimitiveFactory.createKdf(HpkeParameters.KdfId.HKDF_SHA256),
            HpkePrimitiveFactory.createAead(HpkeParameters.AeadId.AES_256_GCM),
            info,
        )

    // ---------------------------------------------------------------- HPKE (gate item 1)

    @Test
    fun hpkeRfc9180VectorThroughTinkInternalContext() {
        val v = json("rfc9180-base-x25519-sha256-aes256gcm.json").asJsonArray[0].asJsonObject
        assertEquals(0, v["mode"].asInt); assertEquals(0x20, v["kem_id"].asInt)
        assertEquals(1, v["kdf_id"].asInt); assertEquals(2, v["aead_id"].asInt)
        val skR = hex(v["skRm"].asString); val pkR = hex(v["pkRm"].asString)
        val enc = hex(v["enc"].asString); val info = hex(v["info"].asString)
        // Raw import/export round trip of the recipient public key.
        assertArrayEquals(pkR, tinkPrivate(skR, pkR).publicKey.publicKeyBytes.toByteArray())
        // Shared secret from Tink's KEM equals the vector.
        val kem = HpkePrimitiveFactory.createKem(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
        assertArrayEquals(hex(v["shared_secret"].asString),
            kem.decapsulate(enc, HpkeKemPrivateKey(Bytes.copyFrom(skR), Bytes.copyFrom(pkR))))
        // Sequence 0 open with the vector's (non-empty) AAD.
        val e0 = v["encryptions"].asJsonArray[0].asJsonObject
        val ctx = internalRecipientContext(enc, skR, pkR, info)
        assertArrayEquals(hex(e0["pt"].asString), ctx.open(hex(e0["ct"].asString), hex(e0["aad"].asString)))
        // BouncyCastle independently: derive the ephemeral key pair from ikmE and seal seq 0.
        val bc = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val kpE = bc.deriveKeyPair(hex(v["ikmE"].asString))
        assertArrayEquals(enc, bc.serializePublicKey(kpE.public))
        val bcCtx = bc.setupBaseS(bc.deserializePublicKey(pkR), info, kpE)
        assertArrayEquals(enc, bcCtx.encapsulation)
        assertArrayEquals(hex(e0["ct"].asString), bcCtx.seal(hex(e0["aad"].asString), hex(e0["pt"].asString)))
        println("FEAS|hpke|rfc9180 seq0 vector: Tink internal open OK, Tink KEM shared_secret OK, BC deterministic seal OK")
    }

    @Test
    fun hpkePublicTinkApiUsesInfoAndEmptyAad() {
        val v = json("rfc9180-base-x25519-sha256-aes256gcm.json").asJsonArray[0].asJsonObject
        val skR = hex(v["skRm"].asString); val pkR = hex(v["pkRm"].asString)
        val ikmE = hex(v["ikmE"].asString)
        val info = byteArrayOf(0x82.toByte(), 0x6e) + "arqs-e2ee.hpke".toByteArray() + byteArrayOf(0x83.toByte(), 0x01)
        val pt = "plaintext for empty-aad mapping".toByteArray()
        // Independent deterministic sender: BouncyCastle, Base mode, explicit info and EMPTY aad.
        val bc = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val kpE = bc.deriveKeyPair(ikmE)
        val sender = bc.setupBaseS(bc.deserializePublicKey(pkR), info, kpE)
        val ct = sender.seal(ByteArray(0), pt)
        val wire = sender.encapsulation + ct
        assertEquals(32 + pt.size + 16, wire.size)
        // Tink public HybridDecrypt (NO_PREFIX) must open enc||ct with contextInfo = info.
        val dec = publicHybridDecrypt(skR, pkR)
        assertArrayEquals(pt, dec.decrypt(wire, info))
        // Wrong info fails; non-empty AAD on the sender side fails through the public API.
        assertThrows(GeneralSecurityException::class.java) { dec.decrypt(wire, info + byteArrayOf(0)) }
        val senderAad = bc.setupBaseS(bc.deserializePublicKey(pkR), info, kpE)
        val ctAad = senderAad.seal(byteArrayOf(1), pt)
        assertThrows(GeneralSecurityException::class.java) { dec.decrypt(senderAad.encapsulation + ctAad, info) }
        // Tink public HybridEncrypt output = enc(32) || ct, opened by BC with info and empty AAD.
        val enc = publicHybridEncrypt(pkR)
        repeat(3) {
            val out = enc.encrypt(pt, info)
            assertEquals(32 + pt.size + 16, out.size)
            val skPair = bc.deserializePrivateKey(skR, pkR)
            assertArrayEquals(pt, bc.open(out.copyOfRange(0, 32), skPair, info, ByteArray(0),
                out.copyOfRange(32, out.size), null, null, null))
            // and by Tink's internal context with empty aad
            assertArrayEquals(pt, internalRecipientContext(out.copyOfRange(0, 32), skR, pkR, info)
                .open(out.copyOfRange(32, out.size), ByteArray(0)))
        }
        // Fresh randomness: two encryptions differ.
        assertTrue(!enc.encrypt(pt, info).contentEquals(enc.encrypt(pt, info)))
        println("FEAS|hpke|public Tink NO_PREFIX: output=enc(32)||ct, contextInfo==info, aad==empty (cross-checked with BC)")
    }

    // ---------------------------------------------------------------- X25519 (gate item 3)

    private val p = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private fun le(x: BigInteger): ByteArray { val b = x.toByteArray().reversedArray(); return b.copyOf(32) }

    private val x25519Inputs: List<Pair<String, ByteArray>> by lazy {
        val o8a = hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
        val o8b = hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
        val nine = le(BigInteger.valueOf(9))
        fun hi(b: ByteArray) = b.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() }
        listOf(
            "u=0" to le(BigInteger.ZERO), "u=1" to le(BigInteger.ONE), "u=p-1" to le(p - BigInteger.ONE),
            "u=order8a" to o8a, "u=order8b" to o8b,
            "u=p (=0 mod p)" to le(p), "u=p+1 (=1 mod p)" to le(p + BigInteger.ONE),
            "u=p+9 (=9 mod p, noncanonical)" to le(p + BigInteger.valueOf(9)),
            "u=2^255-1" to le(BigInteger.ONE.shiftLeft(255) - BigInteger.ONE),
            "u=9|bit255" to hi(nine), "u=0|bit255" to hi(le(BigInteger.ZERO)),
            "u=order8a|bit255" to hi(o8a),
            "u=9 (valid)" to nine,
        )
    }

    private fun outcome(block: () -> ByteArray): String = try {
        val r = block()
        if (r.all { it.toInt() == 0 }) "ZERO-OUTPUT" else "ok:" + hexs(r).take(12)
    } catch (e: Exception) {
        "REJECT(" + e.javaClass.simpleName + ")"
    }

    @Test
    fun x25519ProviderBehaviourMatrix() {
        val sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a") // RFC 7748 Alice
        val pk = com.google.crypto.tink.subtle.X25519.publicFromPrivate(sk)
        val dec = publicHybridDecrypt(sk, pk)
        val bc = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val kf = KeyFactory.getInstance("XDH")
        val jdkPriv = kf.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, sk))
        val maskedEqual = mutableListOf<String>()
        for ((name, u) in x25519Inputs) {
            val tinkDh = outcome { com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, u) }
            val tinkHpke = try {
                dec.decrypt(u + ByteArray(16 + 1), ByteArray(0)); "opened?!"
            } catch (e: GeneralSecurityException) { "REJECT(" + (e.message ?: e.javaClass.simpleName).take(40) + ")" }
            val bcDh = outcome {
                val r = ByteArray(32)
                X25519PrivateKeyParameters(sk, 0).generateSecret(X25519PublicKeyParameters(u, 0), r, 0); r
            }
            val bcHpke = try {
                bc.open(u, bc.deserializePrivateKey(sk, pk), ByteArray(0), ByteArray(0), ByteArray(17), null, null, null)
                "opened?!"
            } catch (e: Exception) { "REJECT(" + (e.message ?: e.javaClass.simpleName).take(40) + ")" }
            val jdk = outcome {
                val ka = KeyAgreement.getInstance("XDH")
                ka.init(jdkPriv)
                val uInt = BigInteger(1, u.reversedArray())
                ka.doPhase(kf.generatePublic(XECPublicKeySpec(NamedParameterSpec.X25519, uInt)), true)
                ka.generateSecret()
            }
            println("FEAS|x25519|$name|tinkDH=$tinkDh|tinkHPKE=$tinkHpke|bcDH=$bcDh|bcHPKE=$bcHpke|jdkXDH=$jdk")
        }
        // Masking evidence: does Tink treat u|bit255 as u?
        val nine = le(BigInteger.valueOf(9))
        val masked = nine.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() }
        if (com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, nine)
                .contentEquals(com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, masked))) maskedEqual += "tink"
        val r1 = ByteArray(32); val r2 = ByteArray(32)
        X25519PrivateKeyParameters(sk, 0).generateSecret(X25519PublicKeyParameters(nine, 0), r1, 0)
        X25519PrivateKeyParameters(sk, 0).generateSecret(X25519PublicKeyParameters(masked, 0), r2, 0)
        if (r1.contentEquals(r2)) maskedEqual += "bc"
        val nc = le(p + BigInteger.valueOf(9))
        val r3 = com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, nc)
        val reduced = com.google.crypto.tink.subtle.X25519.computeSharedSecret(sk, nine).contentEquals(r3)
        println("FEAS|x25519|silently masks bit255: $maskedEqual ; Tink reduces u=p+9 to 9: $reduced")
        // Documented provider behaviour that §5.1 forbids relying on: prevalidation is mandatory.
        assertEquals(listOf("tink", "bc"), maskedEqual)
        assertTrue(reduced)
        for ((name, u) in x25519Inputs) {
            assertEquals(name == "u=9 (valid)", us.voidpoint.arqs.e2ee.internal.X25519Policy.isAcceptable(u), name)
        }
    }

    // ---------------------------------------------------------------- Ed25519 (gate item 4)

    private interface Verifier { val name: String; fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray): Boolean }

    private val verifiers: List<Verifier> = listOf(
        object : Verifier {
            override val name = "tink-subtle-purejava"
            override fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) = try {
                Ed25519Verify(pk).verify(sig, msg); true
            } catch (e: Exception) { false }
        },
        object : Verifier {
            override val name = "tink-keyset-RAW"
            override fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) = try {
                val k = Ed25519PublicKey.create(Ed25519Parameters.Variant.NO_PREFIX, Bytes.copyFrom(pk), null)
                Ed25519Verify.create(k).verify(sig, msg); true
            } catch (e: Exception) { false }
        },
        object : Verifier {
            override val name = "bc-rfc8032"
            override fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) = try {
                pk.size == 32 && sig.size == 64 &&
                    org.bouncycastle.math.ec.rfc8032.Ed25519.verify(sig, 0, pk, 0, msg, 0, msg.size)
            } catch (e: Exception) { false }
        },
        object : Verifier {
            override val name = "jdk-SunEC"
            override fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) = try {
                val b = pk.copyOf(); val xOdd = (b[31].toInt() and 0x80) != 0
                b[31] = (b[31].toInt() and 0x7f).toByte()
                val key = KeyFactory.getInstance("Ed25519").generatePublic(
                    EdECPublicKeySpec(NamedParameterSpec.ED25519, EdECPoint(xOdd, BigInteger(1, b.reversedArray()))))
                val s = Signature.getInstance("Ed25519"); s.initVerify(key); s.update(msg); s.verify(sig)
            } catch (e: Exception) { false }
        },
    )

    /** Exact non-arithmetic supplementary checks from PROTOCOL_V1.md §5.1 (mirrors production). */
    private fun strictPrecheck(pk: ByteArray, sig: ByteArray): Boolean =
        us.voidpoint.arqs.e2ee.internal.Ed25519Policy.precheck(pk, sig)

    private fun expectedSpeccheck(i: Int) = i == 3

    @Test
    fun oracleAgreesWithSpeccheckTable() {
        val cases = json("ed25519-speccheck-cases.json").asJsonArray
        val row = StringBuilder("FEAS|speccheck|ORACLE(cofactorless,cofactored,policy)")
        for (i in 0 until 12) {
            val c = cases[i].asJsonObject
            val v = Ed25519Oracle.evaluate(hex(c["pub_key"].asString), hex(c["message"].asString), hex(c["signature"].asString))
            row.append("|" + (if (v.cofactorless) "V" else "X") + (if (v.cofactored) "V" else "X") + (if (v.policyAccept) "V" else "X"))
            assertEquals(expectedSpeccheck(i), v.policyAccept, "speccheck case $i")
        }
        println(row)
    }

    @Test
    fun ed25519SpeccheckMatrix() {
        val cases = json("ed25519-speccheck-cases.json").asJsonArray
        assertEquals(12, cases.size())
        val header = StringBuilder("FEAS|speccheck|provider")
        for (i in 0 until 12) header.append("|$i")
        println(header.append("|mismatches"))
        val results = HashMap<String, String>()
        println("FEAS|speccheck|EXPECTED(policy)" + (0 until 12).joinToString("") { if (expectedSpeccheck(it)) "|V" else "|X" } + "|0")
        for (v in verifiers) {
            for (strict in listOf(false, true)) {
                var mism = 0
                val row = StringBuilder("FEAS|speccheck|" + v.name + (if (strict) "+strict" else ""))
                for (i in 0 until 12) {
                    val c = cases[i].asJsonObject
                    val pk = hex(c["pub_key"].asString); val m = hex(c["message"].asString); val s = hex(c["signature"].asString)
                    val ok = (!strict || strictPrecheck(pk, s)) && v.verify(pk, m, s)
                    if (ok != expectedSpeccheck(i)) mism++
                    row.append(if (ok) "|V" else "|X")
                }
                println(row.append("|$mism"))
                results[v.name + (if (strict) "+strict" else "")] = row.toString().substringAfter(v.name).substringAfter("|")
            }
        }
        // Chosen production verifier (Tink pure-Java subtle + exact prechecks) matches the policy exactly.
        assertEquals("X|X|X|V|X|X|X|X|X|X|X|X|0", results["tink-subtle-purejava+strict"])
        // BouncyCastle 1.87 accepts cofactored-only cases 4 and 5: unsuitable as the equation provider.
        assertEquals("X|X|X|V|V|V|X|X|X|X|X|X|2", results["bc-rfc8032+strict"])
    }

    @Test
    fun ed25519WycheproofMatrix() {
        val root = json("ed25519_test.json").asJsonObject
        val groups = root["testGroups"].asJsonArray
        val acceptable = HashMap<Boolean, Int>()
        for (v in verifiers) for (strict in listOf(false, true)) {
            var total = 0; var mism = 0; val details = mutableListOf<String>()
            for (g in groups) {
                val go = g.asJsonObject
                val pk = hex(go["publicKey"].asJsonObject["pk"].asString)
                for (t in go["tests"].asJsonArray) {
                    val to = t.asJsonObject
                    val m = hex(to["msg"].asString); val s = hex(to["sig"].asString)
                    val oracle = Ed25519Oracle.evaluate(pk, m, s)
                    val expected = oracle.policyAccept
                    if (!strict && v === verifiers[0]) {
                        val r = to["result"].asString
                        if ((r == "valid" && !expected) || (r == "invalid" && expected))
                            println("FEAS|wycheproof-ed25519|ORACLE-DISAGREES-WITH-WYCHEPROOF|tc" + to["tcId"].asInt + "|" + r + "|" + oracle)
                        if (r == "acceptable") acceptable.merge(expected, 1, Int::plus)
                    }
                    val ok = (!strict || strictPrecheck(pk, s)) && v.verify(pk, m, s)
                    total++
                    if (ok != expected) { mism++; details += "tc" + to["tcId"].asInt + "(" + to["result"].asString + ")" }
                }
            }
            if (v === verifiers[0] && !strict) println("FEAS|wycheproof-ed25519|acceptable-vectors policy verdicts (true=accept): $acceptable")
            println("FEAS|wycheproof-ed25519|" + v.name + (if (strict) "+strict" else "") + "|total=$total|mismatch=$mism|" + details.take(20))
            if (strict) assertEquals(0, mism, v.name + "+strict vs policy oracle")
        }
    }

    @Test
    fun ed25519Rfc8032VectorsAndRawKeys() {
        for (t in json("rfc8032-ed25519.json").asJsonArray) {
            val o = t.asJsonObject
            val sk = hex(o["secret"].asString); val pk = hex(o["public"].asString)
            val m = hex(o["message"].asString); val sig = hex(o["signature"].asString)
            // Tink: raw seed import, raw public export, deterministic signing.
            val pub = Ed25519PublicKey.create(Ed25519Parameters.Variant.NO_PREFIX, Bytes.copyFrom(pk), null)
            val priv = Ed25519PrivateKey.create(pub, SecretBytes.copyFrom(sk, InsecureSecretKeyAccess.get()))
            assertArrayEquals(pk, priv.publicKey.publicKeyBytes.toByteArray())
            assertArrayEquals(sig, Ed25519Sign.create(priv).sign(m))
            assertArrayEquals(sig, Ed25519Sign(sk).sign(m))
            // Mismatched public key is rejected at import time.
            val wrong = pk.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertThrows(GeneralSecurityException::class.java) {
                Ed25519PrivateKey.create(Ed25519PublicKey.create(Ed25519Parameters.Variant.NO_PREFIX, Bytes.copyFrom(wrong), null),
                    SecretBytes.copyFrom(sk, InsecureSecretKeyAccess.get()))
            }
            for (v in verifiers) assertTrue(v.verify(pk, m, sig), v.name + " " + o["name"].asString)
            assertTrue(strictPrecheck(pk, sig))
        }
        // HPKE private import rejects a mismatched public key as well.
        val sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val pk = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        assertArrayEquals(pk, com.google.crypto.tink.subtle.X25519.publicFromPrivate(sk))
        tinkPrivate(sk, pk)
        assertThrows(GeneralSecurityException::class.java) { tinkPrivate(sk, pk.copyOf().also { it[0] = 0 }) }
        println("FEAS|ed25519|RFC 8032 7.1 vectors: Tink raw import/sign OK, all verifiers accept")
    }

    @Test
    fun edwardsSmallOrderTableIsExact() {
        // Test-only BigInteger check that the 8 canonical encodings in Ed25519Policy are exactly the
        // points P with [8]P = O (on-curve, decodable). Not used by production code.
        val d = BigInteger("-121665").multiply(BigInteger("121666").modInverse(p)).mod(p)
        val sqrtM1 = BigInteger.TWO.modPow((p - BigInteger.ONE).divide(BigInteger.valueOf(4)), p)
        fun decode(e: ByteArray): Pair<BigInteger, BigInteger>? {
            val b = e.copyOf(); val sign = (b[31].toInt() shr 7) and 1; b[31] = (b[31].toInt() and 0x7f).toByte()
            val y = BigInteger(1, b.reversedArray()); if (y >= p) return null
            val u = (y * y - BigInteger.ONE).mod(p); val vv = (d * y * y + BigInteger.ONE).mod(p)
            val x2 = u * vv.modInverse(p) % p
            var x = x2.modPow((p + BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), p)
            if ((x * x - x2).mod(p) != BigInteger.ZERO) x = x * sqrtM1 % p
            if ((x * x - x2).mod(p) != BigInteger.ZERO) return null
            if (x == BigInteger.ZERO && sign == 1) return null
            if (x.testBit(0) != (sign == 1)) x = p - x
            return x to y
        }
        fun add(a: Pair<BigInteger, BigInteger>, b: Pair<BigInteger, BigInteger>): Pair<BigInteger, BigInteger> {
            val (x1, y1) = a; val (x2, y2) = b
            val t = d * x1 * x2 * y1 * y2 % p
            val x3 = (x1 * y2 + x2 * y1) * (BigInteger.ONE + t).modInverse(p) % p
            val y3 = (y1 * y2 + x1 * x2) * (BigInteger.ONE - t).mod(p).modInverse(p) % p
            return x3.mod(p) to y3.mod(p)
        }
        val table = us.voidpoint.arqs.e2ee.internal.Ed25519Policy.smallOrderEncodingsForTest()
        assertEquals(8, table.size)
        val seen = HashSet<Pair<BigInteger, BigInteger>>()
        for (e in table) {
            val pt = decode(e) ?: error("table entry does not decode: " + hexs(e))
            var q = pt; repeat(3) { q = add(q, q) }
            assertEquals(BigInteger.ZERO to BigInteger.ONE, q, "8P != O for " + hexs(e))
            seen += pt
        }
        assertEquals(8, seen.size) // 8 distinct points = the full 8-torsion subgroup
        println("FEAS|ed25519|small-order table: 8 distinct canonical encodings, each [8]P=O (BigInteger test-only check)")
    }

    companion object {
        fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        fun hexs(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
        @Suppress("unused") fun arr(a: JsonArray) = a
        @Suppress("unused") fun obj(o: JsonObject) = o
    }
}
