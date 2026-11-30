package example;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import us.voidpoint.arqs.e2ee.AcceptanceResult;
import us.voidpoint.arqs.e2ee.AcceptedInvitation;
import us.voidpoint.arqs.e2ee.ApplicationContext;
import us.voidpoint.arqs.e2ee.CompletedPairing;
import us.voidpoint.arqs.e2ee.CreatedInvitation;
import us.voidpoint.arqs.e2ee.E2ee;
import us.voidpoint.arqs.e2ee.E2eeConfig;
import us.voidpoint.arqs.e2ee.E2eeException;
import us.voidpoint.arqs.e2ee.ErrorCategory;
import us.voidpoint.arqs.e2ee.InspectedArtifact;
import us.voidpoint.arqs.e2ee.InspectedInvitation;
import us.voidpoint.arqs.e2ee.InspectedResponse;
import us.voidpoint.arqs.e2ee.OpenResult;
import us.voidpoint.arqs.e2ee.PairingApproval;
import us.voidpoint.arqs.e2ee.ReceiveOutcome;
import us.voidpoint.arqs.e2ee.SealedMessage;
import us.voidpoint.arqs.e2ee.VerifiedMessage;
import us.voidpoint.arqs.e2ee.testing.InMemorySecurityStore;
import us.voidpoint.arqs.e2ee.testing.InsecureTestKeyProtector;

/**
 * Plain-Java consumer of the Kotlin/JVM library: offline pairing, seal, open and transactional
 * acceptance. Uses the explicitly TEST-ONLY in-memory store; a real application supplies a durable
 * SecurityStore backed by its own database and a real KeyProtector.
 */
public final class JavaConsumer {
    private JavaConsumer() {}

    public static String runDemo() throws E2eeException {
        ApplicationContext ctx = ApplicationContext.of("com.example.java-consumer");
        E2ee alice = E2ee.initialize(new InMemorySecurityStore(), new InsecureTestKeyProtector(), ctx);
        E2ee bob = E2ee.initialize(new InMemorySecurityStore(), new InsecureTestKeyProtector(), ctx, E2eeConfig.defaults());

        CreatedInvitation inv = alice.createInvitation(60_000L);
        InspectedArtifact seen = bob.inspect(inv.text());
        InspectedInvitation invitation = (InspectedInvitation) seen;
        // The user compares invitation.getPeerIdentityId() out of band, then approves it explicitly.
        AcceptedInvitation accepted = bob.acceptInvitation(invitation, PairingApproval.of(invitation.getPeerIdentityId()));
        InspectedResponse response = (InspectedResponse) alice.inspect(accepted.responseText());
        CompletedPairing done = alice.completePairing(response, PairingApproval.of(response.getPeerIdentityId()));

        byte[] payload = "hello from Java".getBytes(StandardCharsets.UTF_8);
        SealedMessage sealed = alice.seal(done.getRelationshipId(), payload);
        OpenResult opened = bob.open(sealed.envelopeBytes());
        if (opened.getStatus() != OpenResult.Status.VERIFIED) throw new IllegalStateException("not verified");
        VerifiedMessage msg = opened.getVerifiedMessage();
        final byte[][] inbox = new byte[1][];
        AcceptanceResult first = bob.acceptVerified(msg, (tx, m) -> inbox[0] = m.payload());
        AcceptanceResult second = bob.acceptVerified(bob.open(sealed.envelopeBytes()).getVerifiedMessage(), (tx, m) -> {
            throw new IllegalStateException("must not be called for a duplicate");
        });
        if (first.getOutcome() != ReceiveOutcome.ACCEPTED || second.getOutcome() != ReceiveOutcome.DUPLICATE) {
            throw new IllegalStateException("unexpected acceptance outcomes");
        }
        if (!Arrays.equals(payload, inbox[0])) throw new IllegalStateException("payload mismatch");
        try {
            alice.seal(done.getRelationshipId(), new byte[E2eeConfig.defaults().getMaxPayloadBytes() + 1]);
            throw new IllegalStateException("expected PAYLOAD_TOO_LARGE");
        } catch (E2eeException e) {
            if (e.getCategory() != ErrorCategory.PAYLOAD_TOO_LARGE) throw e;
        }
        return new String(inbox[0], StandardCharsets.UTF_8) + " / " + msg.getMessageId().toHex();
    }

    public static void main(String[] args) throws E2eeException {
        System.out.println("Java consumer OK: " + runDemo());
    }
}
