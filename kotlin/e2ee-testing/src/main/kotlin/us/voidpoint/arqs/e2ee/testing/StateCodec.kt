package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ReplayRecord
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.ResponderState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.TerminalReason
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException

/** TEST-ONLY binary serialization of [StoreState] for [FileSecurityStore]. Not a shared format. */
internal object StateCodec {
    private const val MAGIC = "ARQS-E2EE-KOTLIN-TEST-STORE-2"
    /** Format 1 lacked the deferral monotonic anchor (Draft Revision 5); still readable. */
    private const val MAGIC_V1 = "ARQS-E2EE-KOTLIN-TEST-STORE-1"
    private const val MAX_BLOB = 64 * 1024 * 1024

    private fun DataOutputStream.bytes(b: ByteArray?) { if (b == null) writeInt(-1) else { writeInt(b.size); write(b) } }
    private fun DataInputStream.bytes(): ByteArray? {
        val n = readInt()
        if (n == -1) return null
        if (n < 0 || n > MAX_BLOB) throw IOException("corrupt length")
        return ByteArray(n).also { readFully(it) }
    }
    private fun DataInputStream.req(): ByteArray = bytes() ?: throw IOException("unexpected null")
    private fun DataOutputStream.str(s: String?) = bytes(s?.toByteArray(Charsets.UTF_8))
    private fun DataInputStream.str(): String? = bytes()?.toString(Charsets.UTF_8)

    fun encode(s: StoreState): ByteArray {
        val bo = ByteArrayOutputStream()
        DataOutputStream(bo).apply {
            writeUTF(MAGIC)
            val id = s.identity
            writeBoolean(id != null)
            if (id != null) { str(id.context); bytes(id.x25519Public); bytes(id.ed25519Public); bytes(id.protectedPrivateKeys); writeLong(id.createdAtMillis) }
            val c = s.clock
            writeBoolean(c != null)
            if (c != null) { writeLong(c.highWaterMillis); writeLong(c.epoch); writeBoolean(c.awaitingAcknowledgment) }
            writeInt(s.invitations.size)
            for (r in s.invitations.values) {
                bytes(r.invitationId); str(r.context); bytes(r.artifactBytes); writeLong(r.createdAtMillis); writeLong(r.expiresAtMillis)
                writeLong(r.lifetimeMillis); str(r.monotonicDomain); writeLong(r.monotonicCreatedNanos); writeUTF(r.state.name)
                writeUTF(r.terminalReason.name); bytes(r.acceptedResponseBytes); bytes(r.relationshipId)
            }
            writeInt(s.responders.size)
            for (r in s.responders.values) {
                bytes(r.invitationHash); bytes(r.initiatorIdentityId); str(r.context); bytes(r.invitationId); bytes(r.invitationBytes)
                bytes(r.responseBytes); bytes(r.relationshipId); writeUTF(r.state.name)
            }
            writeInt(s.relationships.size)
            for (r in s.relationships.values) {
                bytes(r.relationshipId); bytes(r.peerIdentityId); bytes(r.peerX25519Public); bytes(r.peerEd25519Public); str(r.context)
                str(r.profile); writeUTF(r.role.name); writeUTF(r.state.name); writeLong(r.createdAtMillis); writeLong(r.revokedAtMillis)
            }
            writeInt(s.replays.size)
            for (r in s.replays.values) { bytes(r.relationshipId); bytes(r.senderIdentityId); bytes(r.messageId); bytes(r.contentDigest) }
            writeInt(s.deferrals.size)
            for (r in s.deferrals.values) {
                bytes(r.digest); bytes(r.ciphertext); writeLong(r.sizeBytes); writeLong(r.firstReceiptMillis); writeLong(r.deadlineMillis)
                writeInt(r.eligibleInvitationIds.size); for (e in r.eligibleInvitationIds) bytes(e); writeBoolean(r.terminal)
                str(r.monotonicDomain); writeLong(r.monotonicReceiptNanos)
            }
            writeInt(s.app.size)
            for ((k, v) in s.app) { str(k); bytes(v) }
            flush()
        }
        return bo.toByteArray()
    }

    fun decode(b: ByteArray): StoreState {
        val s = StoreState()
        DataInputStream(ByteArrayInputStream(b)).apply {
            val v2 = when (readUTF()) { MAGIC -> true; MAGIC_V1 -> false; else -> throw IOException("not a test store") }
            if (readBoolean()) s.identity = IdentityRecord(str()!!, req(), req(), req(), readLong())
            if (readBoolean()) s.clock = ClockRecord(readLong(), readLong(), readBoolean())
            repeat(count()) {
                val r = InvitationRecord(req(), str()!!, req(), readLong(), readLong(), readLong(), str(), readLong(),
                    InvitationState.valueOf(readUTF()), TerminalReason.valueOf(readUTF()), bytes(), bytes())
                s.invitations[hex(r.invitationId)] = r
            }
            repeat(count()) {
                val r = ResponderRecord(req(), req(), str()!!, req(), req(), req(), req(), ResponderState.valueOf(readUTF()))
                s.responders[hex(r.invitationHash)] = r
            }
            repeat(count()) {
                val r = RelationshipRecord(req(), req(), req(), req(), str()!!, str()!!, Role.valueOf(readUTF()),
                    RelationshipState.valueOf(readUTF()), readLong(), readLong())
                s.relationships[hex(r.relationshipId)] = r
            }
            repeat(count()) {
                val r = ReplayRecord(req(), req(), req(), req())
                s.replays[replayKey(r.relationshipId, r.senderIdentityId, r.messageId)] = r
            }
            repeat(count()) {
                val dg = req(); val ct = bytes(); val size = readLong(); val first = readLong(); val dl = readLong()
                val ids = List(count()) { req() }
                val terminal = readBoolean()
                val dom = if (v2) str() else null
                val mono = if (v2) readLong() else 0L
                s.deferrals[hex(dg)] = DeferralRecord(dg, ct, size, first, dl, ids, terminal, dom, mono)
            }
            repeat(count()) { val k = str()!!; s.app[k] = req() }
            if (read() != -1) throw IOException("trailing data")
        }
        return s
    }

    private fun DataInputStream.count(): Int = readInt().also { if (it < 0 || it > 10_000_000) throw IOException("corrupt count") }
}
