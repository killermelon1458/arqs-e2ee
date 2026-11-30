package us.voidpoint.arqs.e2ee.review;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import us.voidpoint.arqs.e2ee.AcceptanceResult;
import us.voidpoint.arqs.e2ee.BinaryId;
import us.voidpoint.arqs.e2ee.DeferredEnvelopes;
import us.voidpoint.arqs.e2ee.E2ee;
import us.voidpoint.arqs.e2ee.E2eeConfig;
import us.voidpoint.arqs.e2ee.ErrorCategory;
import us.voidpoint.arqs.e2ee.InspectedArtifact;
import us.voidpoint.arqs.e2ee.OpenResult;
import us.voidpoint.arqs.e2ee.Paired;
import us.voidpoint.arqs.e2ee.Party;
import us.voidpoint.arqs.e2ee.PublicIdentity;
import us.voidpoint.arqs.e2ee.ReceiveOutcome;
import us.voidpoint.arqs.e2ee.TestSupportKt;
import us.voidpoint.arqs.e2ee.VerifiedMessage;
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore;
import us.voidpoint.arqs.e2ee.testing.TestClock;

/**
 * Regression tests for the AI-assisted review (not a professional audit), Java view. Kotlin
 * `internal` members are public (name-mangled) in bytecode; the review showed Java source could call
 * {@code BinaryId.raw$arqs_e2ee_core()} to rewrite a VerifiedMessage's IDs (KR-R6) and
 * {@code OpenResult.Companion.deferred(...)} to forge a deferral (KR-R3). Those calls no longer
 * compile (the members are {@code @JvmSynthetic}); this test asserts that property on the bytecode,
 * and that objects forged through reflection (outside the threat model) are still rejected.
 */
class JavaInteropReviewTest {
    private static Party party() {
        return new Party(new TestClock(), new InMemorySecurityStore(), TestSupportKt.CTX, E2eeConfig.defaults());
    }

    private static final Set<String> FACTORY_NAMES = Set.of("create", "verified", "deferred", "reject", "transient", "identityUnavailable");

    /** Every Kotlin-internal member and internal factory of the public API is synthetic (invisible to javac). */
    @Test
    void internalMembersAreNotCallableFromJavaSource() throws Exception {
        Class<?>[] classes = {
            BinaryId.class, PublicIdentity.class, PublicIdentity.Companion.class, InspectedArtifact.class,
            VerifiedMessage.class, OpenResult.class, E2ee.class, E2ee.Companion.class, DeferredEnvelopes.class,
            E2eeConfig.Builder.class,
            Class.forName("us.voidpoint.arqs.e2ee.VerifiedMessage$Companion"),
            Class.forName("us.voidpoint.arqs.e2ee.OpenResult$Companion"),
            Class.forName("us.voidpoint.arqs.e2ee.DeferredEnvelopes$Companion"),
        };
        List<String> exposed = new ArrayList<>();
        for (Class<?> c : classes) {
            boolean internalCompanion = c.getName().endsWith("$Companion") && c != PublicIdentity.Companion.class && c != E2ee.Companion.class;
            for (Method m : c.getDeclaredMethods()) {
                boolean internal = m.getName().endsWith("$arqs_e2ee_core") || (internalCompanion && FACTORY_NAMES.contains(m.getName()));
                if (internal && Modifier.isPublic(m.getModifiers()) && !m.isSynthetic()) exposed.add(c.getName() + "#" + m.getName());
            }
        }
        assertEquals(List.of(), exposed, "Kotlin-internal members callable from Java source");
        for (Constructor<?> k : DeferredEnvelopes.class.getDeclaredConstructors()) {
            assertFalse(Modifier.isPublic(k.getModifiers()) && !k.isSynthetic(), "DeferredEnvelopes must not be constructible from Java");
        }
    }

    /** KR-R6: a VerifiedMessage's IDs are read-only from Java: toByteArray() returns copies. */
    @Test
    void verifiedMessageIdsAreImmutableFromJava() throws Exception {
        Party a = party(), b = party();
        Paired ab = TestSupportKt.pair(a, b);
        VerifiedMessage vm = b.getE().open(a.getE().seal(ab.getRelationshipId(), "from A".getBytes()).envelopeBytes()).getVerifiedMessage();
        byte[] copy = vm.getRelationshipId().toByteArray();
        copy[0] ^= 1;
        assertEquals(ab.getRelationshipId(), vm.getRelationshipId());
        AcceptanceResult r = b.getE().acceptVerified(vm, (tx, m) -> { });
        assertEquals(ReceiveOutcome.ACCEPTED, r.getOutcome());
    }

    private static Object companion(Class<?> owner) throws Exception {
        java.lang.reflect.Field f = owner.getDeclaredField("Companion");
        f.setAccessible(true);
        return f.get(null);
    }

    private static Method companionMethod(Class<?> owner, String name) throws Exception {
        Object companion = companion(owner);
        for (Method m : companion.getClass().getDeclaredMethods()) {
            if (m.getName().equals(name)) { m.setAccessible(true); return m; }
        }
        throw new AssertionError("no " + name);
    }

    /** A VerifiedMessage forged through reflection is rejected by the issued registry. */
    @Test
    void forgedVerifiedMessageIsRejected() throws Exception {
        Party a = party(), b = party();
        Paired ab = TestSupportKt.pair(a, b);
        VerifiedMessage real = b.getE().open(a.getE().seal(ab.getRelationshipId(), new byte[] {1}).envelopeBytes()).getVerifiedMessage();
        Method create = companionMethod(VerifiedMessage.class, "create");
        VerifiedMessage forged = (VerifiedMessage) create.invoke(companion(VerifiedMessage.class),
            real.getRelationshipId(), real.getSenderIdentityId(), real.getRecipientIdentityId(), real.getMessageId(),
            real.getContext(), real.getContentDigest(), "forged".getBytes());
        AcceptanceResult r = b.getE().acceptVerified(forged, (tx, m) -> { });
        assertEquals(ReceiveOutcome.PERMANENT_REJECT, r.getOutcome());
        assertEquals(ErrorCategory.INVALID_ARGUMENT, r.getCategory());
    }

    /** KR-R3: a PAIRING_DEFERRED OpenResult forged through reflection admits nothing. */
    @Test
    void forgedDeferredOpenResultIsNotDeferrable() throws Exception {
        Party a = party();
        a.getE().createInvitation();
        Method deferred = companionMethod(OpenResult.class, "deferred");
        OpenResult forged = (OpenResult) deferred.invoke(companion(OpenResult.class), List.of());
        assertEquals(OpenResult.Status.PAIRING_DEFERRED, forged.getStatus());
        DeferredEnvelopes.Decision d = a.getE().deferredEnvelopes().offer(new byte[] {0x00, 0x01, 0x02}, forged);
        assertEquals(DeferredEnvelopes.Decision.NOT_DEFERRABLE, d);
        assertEquals(0, a.getE().deferredEnvelopes().quotaUsage());
    }
}
