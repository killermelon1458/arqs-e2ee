package us.voidpoint.arqs.e2ee.android

import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import us.voidpoint.arqs.e2ee.android.testkit.Scenarios
import us.voidpoint.arqs.e2ee.android.testkit.SoftwareKeySource

/** End-to-end engine scenarios on the JVM: real SQLite store (Robolectric), software key source. */
@RunWith(RobolectricTestRunner::class)
class EngineScenariosJvmTest {
    private val src = SoftwareKeySource()
    private val s = Scenarios(ApplicationProvider.getApplicationContext()) { ns -> AndroidKeystoreKeyProtector(ns, KeystorePolicy.defaults(), src) }

    @After fun cleanup() = s.cleanup()

    @Test fun pairingAndMessagingRoundTrip() = s.pairingAndMessagingRoundTrip()
    @Test fun handlerFailureRollsBackReplayAndInbox() = s.handlerFailureRollsBackReplayAndInbox()
    @Test fun concurrentAcceptanceIsExactlyOnce() = s.concurrentAcceptanceIsExactlyOnce()
    @Test fun revocationBlocksPendingVerifiedMessage() = s.revocationBlocksPendingVerifiedMessage()
    @Test fun restartPersistence() = s.restartPersistence()
    @Test fun resetDisablesOldRelationshipsAndNotifies() = s.resetDisablesOldRelationshipsAndNotifies()
    @Test fun resetNotificationIsRedeliveredAfterListenerFailure() = s.resetNotificationIsRedeliveredAfterListenerFailure()
    @Test fun deletedWrappingKeyIsExplicitAndNotRegenerated() = s.deletedWrappingKeyIsExplicitAndNotRegenerated { src.delete(it) }
    @Test fun tamperedStoredBlobIsDetected() = s.tamperedStoredBlobIsDetected()
}
