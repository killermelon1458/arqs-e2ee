package us.voidpoint.arqs.e2ee.review;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import us.voidpoint.arqs.e2ee.AcceptanceResult;
import us.voidpoint.arqs.e2ee.DeferredEnvelopes;
import us.voidpoint.arqs.e2ee.E2eeConfig;
import us.voidpoint.arqs.e2ee.ErrorCategory;
import us.voidpoint.arqs.e2ee.IdentityId;
import us.voidpoint.arqs.e2ee.OpenResult;
import us.voidpoint.arqs.e2ee.Paired;
import us.voidpoint.arqs.e2ee.Party;
import us.voidpoint.arqs.e2ee.ReceiveOutcome;
import us.voidpoint.arqs.e2ee.TestSupportKt;
import us.voidpoint.arqs.e2ee.VerifiedMessage;
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore;
import us.voidpoint.arqs.e2ee.testing.TestClock;

/**
 * Independent AI-assisted review (not a professional audit): Java sees Kotlin `internal` members as
 * public (name-mangled) bytecode. No reflection is used below.
 */
class JavaInteropReviewTest {
    private static Party party() {
        return new Party(new TestClock(), new InMemorySecurityStore(), TestSupportKt.CTX, E2eeConfig.defaults());
    }

    /** R6: a VerifiedMessage is mutable after verification via BinaryId.raw$arqs_e2ee_core(). */
    @Test
    void verifiedMessageIdsCanBeRewrittenFromJavaBeforeAcceptance() throws Exception {
        Party a = party(), b = party(), c = party();
        Paired ab = TestSupportKt.pair(a, b);
        Paired cb = TestSupportKt.pair(c, b);
        byte[] env = a.getE().seal(ab.getRelationshipId(), "from A".getBytes()).envelopeBytes();
        VerifiedMessage vm = b.getE().open(env).getVerifiedMessage();
        // Rewrite the authenticated relationship and sender in place (backing arrays, no reflection).
        System.arraycopy(cb.getRelationshipId().toByteArray(), 0, vm.getRelationshipId().raw$arqs_e2ee_core(), 0, 32);
        System.arraycopy(c.getId().toByteArray(), 0, vm.getSenderIdentityId().raw$arqs_e2ee_core(), 0, 32);
        AtomicReference<IdentityId> seen = new AtomicReference<>();
        AcceptanceResult r = b.getE().acceptVerified(vm, (tx, m) -> seen.set(m.getSenderIdentityId()));
        assertEquals(ReceiveOutcome.ACCEPTED, r.getOutcome());
        assertEquals(c.getId(), seen.get(), "A's message accepted and attributed to C under C's relationship");
        assertArrayEquals("from A".getBytes(), vm.payload());
    }

    /** Forged VerifiedMessage via the public-in-bytecode internal companion: rejected by the issued registry (sound). */
    @Test
    void forgedVerifiedMessageIsRejected() throws Exception {
        Party a = party(), b = party();
        Paired ab = TestSupportKt.pair(a, b);
        byte[] env = a.getE().seal(ab.getRelationshipId(), new byte[] {1}).envelopeBytes();
        VerifiedMessage real = b.getE().open(env).getVerifiedMessage();
        VerifiedMessage forged = VerifiedMessage.Companion.create(real.getRelationshipId(), real.getSenderIdentityId(),
            real.getRecipientIdentityId(), real.getMessageId(), real.getContext(), real.getContentDigest(), "forged".getBytes());
        AcceptanceResult r = b.getE().acceptVerified(forged, (tx, m) -> { });
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.getOutcome());
        assertEquals(ErrorCategory.INVALID_ARGUMENT, r.getCategory());
    }

    /** R3 variant: a forged PAIRING_DEFERRED OpenResult admits arbitrary bytes without ever calling open(). */
    @Test
    void forgedDeferredOpenResultAdmitsArbitraryBytes() throws Exception {
        Party a = party();
        a.getE().createInvitation();
        OpenResult forged = OpenResult.Companion.deferred(List.of());
        DeferredEnvelopes.Decision d = a.getE().deferredEnvelopes().offer(new byte[] {0x00, 0x01, 0x02}, forged);
        assertEquals(DeferredEnvelopes.Decision.STORED, d);
    }
}
