package example.arqs.consumer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import us.voidpoint.arqs.e2ee.InspectedInvitation
import us.voidpoint.arqs.e2ee.InspectedResponse
import us.voidpoint.arqs.e2ee.PairingApproval
import us.voidpoint.arqs.e2ee.ReceiveOutcome
import us.voidpoint.arqs.e2ee.android.BackupExclusion

/** acceptVerified inside the app's Room transaction, from the published local-Maven artifacts. */
@RunWith(AndroidJUnit4::class)
class RoomIntegrationTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun pairSealAcceptInsideRoomTransaction() {
        val tag = System.nanoTime().toString(36)
        val alice = SecureSync.open(ctx, ConsumerDatabase.open(ctx, "alice-$tag.db"), "alice$tag")
        val bob = SecureSync.open(ctx, ConsumerDatabase.open(ctx, "bob-$tag.db"), "bob$tag")
        val inv = alice.e2ee.createInvitation()
        val seen = bob.e2ee.inspect(inv.text()) as InspectedInvitation
        val acc = bob.e2ee.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId))
        val resp = alice.e2ee.inspect(acc.responseText()) as InspectedResponse
        val rid = alice.e2ee.completePairing(resp, PairingApproval.of(resp.peerIdentityId)).relationshipId

        val env = alice.e2ee.seal(rid, "session record".toByteArray()).envelopeBytes()
        assertEquals(ReceiveOutcome.TRANSIENT, bob.receive(env, failInsideTransaction = true))
        assertEquals(0, bob.db.inbox().count()) // Room write rolled back with the replay record
        assertEquals(ReceiveOutcome.ACCEPTED, bob.receive(env))
        assertEquals(ReceiveOutcome.DUPLICATE, bob.receive(env))
        assertEquals(1, bob.db.inbox().count())

        // restart: reopen Room and reload the identity (no regeneration)
        val id = bob.e2ee.identityId
        bob.db.close()
        val bob2 = SecureSync.open(ctx, ConsumerDatabase.open(ctx, "bob-$tag.db"), "bob$tag")
        assertEquals(id, bob2.e2ee.identityId)
        assertEquals(ReceiveOutcome.DUPLICATE, bob2.receive(env))

        val report = BackupExclusion.check(ctx, listOf(BackupExclusion.toRulePath(ctx, ctx.getDatabasePath("consumer.db"))),
            R.xml.data_extraction_rules, R.xml.backup_rules)
        assertTrue(report.issues.toString(), report.isExcluded)
        println("ARQSTEST|consumer|$report")
        bob2.db.close(); alice.db.close()
        for (n in listOf("alice-$tag.db", "bob-$tag.db")) ctx.deleteDatabase(n)
    }
}
