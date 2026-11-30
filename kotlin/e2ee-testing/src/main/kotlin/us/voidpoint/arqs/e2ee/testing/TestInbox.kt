package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.AcceptanceHandler
import us.voidpoint.arqs.e2ee.VerifiedMessage
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import java.util.concurrent.atomic.AtomicInteger

/**
 * TEST-ONLY application inbox writing `inbox/<relationship>/<message-id>` rows inside the
 * acceptance transaction (requires a store whose transactions implement [AppDataTransaction]).
 */
public class TestInbox : AcceptanceHandler {
    /** Number of handler invocations (including ones later rolled back). */
    public val invocations: AtomicInteger = AtomicInteger()
    @Volatile public var failNext: Int = 0

    override fun onNewMessage(tx: StoreTransaction, message: VerifiedMessage) {
        invocations.incrementAndGet()
        val app = tx as? AppDataTransaction ?: throw IllegalStateException("store does not support app data")
        val key = key(message)
        if (app.getAppData(key) != null) throw IllegalStateException("inbox row already exists")
        app.putAppData(key, message.payload())
        if (failNext > 0) { failNext--; throw IllegalStateException("test: application write failed") }
    }

    public companion object {
        @JvmStatic public fun key(m: VerifiedMessage): String = "inbox/" + m.relationshipId.toHex() + "/" + m.messageId.toHex()
    }
}
