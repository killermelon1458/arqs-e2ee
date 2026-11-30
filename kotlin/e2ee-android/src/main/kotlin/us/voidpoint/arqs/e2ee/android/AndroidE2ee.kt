package us.voidpoint.arqs.e2ee.android

import us.voidpoint.arqs.e2ee.ApplicationContext
import us.voidpoint.arqs.e2ee.E2ee
import us.voidpoint.arqs.e2ee.E2eeClock
import us.voidpoint.arqs.e2ee.E2eeConfig
import us.voidpoint.arqs.e2ee.E2eeException
import us.voidpoint.arqs.e2ee.ErrorCategory
import us.voidpoint.arqs.e2ee.IdentityId
import us.voidpoint.arqs.e2ee.RelationshipId
import us.voidpoint.arqs.e2ee.codec.WireCodec
import us.voidpoint.arqs.e2ee.store.RelationshipState

/**
 * Android lifecycle helpers around the core [E2ee] engine: typed Keystore failures on load, key
 * cleanup after initialization/reset, and a durable reset notification for transport cleanup.
 * All methods block; call them off the main thread.
 */
public object AndroidE2ee {

    /**
     * Loads the existing identity (never creates or regenerates keys). On failure throws
     * [IdentityLoadException] carrying the core category and, for key-protection failures, the
     * typed [KeystoreKeyException] (KEY_INVALIDATED, KEY_MISSING, TAMPERED, ...).
     */
    @JvmStatic
    @JvmOverloads
    @Throws(IdentityLoadException::class)
    public fun load(
        store: AndroidSqliteSecurityStore,
        protector: AndroidKeystoreKeyProtector,
        config: E2eeConfig = E2eeConfig.defaults(),
        clock: E2eeClock = E2eeClock.system(),
    ): E2ee {
        protector.takeLastFailure()
        try {
            return E2ee.load(store, protector, config, clock)
        } catch (e: E2eeException) {
            val key = protector.takeLastFailure()
            throw IdentityLoadException(e.category, key, e)
        }
    }

    /**
     * First initialization ([E2ee.initialize]) followed by deletion of wrapping keys of this
     * namespace that no committed identity uses (e.g. left by an earlier failed attempt).
     */
    @JvmStatic
    @JvmOverloads
    @Throws(E2eeException::class)
    public fun initialize(
        store: AndroidSqliteSecurityStore,
        protector: AndroidKeystoreKeyProtector,
        context: ApplicationContext,
        config: E2eeConfig = E2eeConfig.defaults(),
        clock: E2eeClock = E2eeClock.system(),
    ): E2ee {
        val e = E2ee.initialize(store, protector, context, config, clock)
        pruneKeysQuietly(store, protector)
        return e
    }

    /**
     * Explicit reset (PROTOCOL_V1.md §5.1; core [E2ee.reset]): in one transaction every old pairing,
     * trust, replay, deferral and clock record is removed (all old relationships are disabled) and
     * a new identity with a NEW Keystore wrapping key is installed. Then [listener] is notified with
     * the relationships that were ACTIVE so the application can schedule transport cleanup, and the
     * old wrapping keys are deleted.
     *
     * The notification is durable: it is journaled before the reset; if the process dies or
     * [listener] throws, call [deliverPendingResetNotification] at the next start.
     * Use this also to recover from KEY_INVALIDATED / KEY_MISSING / TAMPERED (no automatic reset).
     */
    @JvmStatic
    @JvmOverloads
    @Throws(E2eeException::class)
    public fun reset(
        store: AndroidSqliteSecurityStore,
        protector: AndroidKeystoreKeyProtector,
        context: ApplicationContext,
        listener: ResetListener,
        config: E2eeConfig = E2eeConfig.defaults(),
        clock: E2eeClock = E2eeClock.system(),
    ): E2ee {
        val journal = try {
            store.inTransaction { t ->
                val id = t.readIdentity()
                val active = t.listRelationships().filter { it.state == RelationshipState.ACTIVE }.map { it.relationshipId }
                AndroidSqliteSecurityStore.ResetJournal(
                    id?.let { WireCodec.identityId(it.x25519Public, it.ed25519Public) } ?: ByteArray(0), active, clock.wallMillis())
            }
        } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read state before reset", e)
        }
        try { store.writeResetJournal(journal) } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot journal reset", e)
        }
        val result = E2ee.reset(store, protector, context, config, clock)
        val oldId = if (journal.oldIdentityId.isEmpty()) null else IdentityId(journal.oldIdentityId)
        listener.onIdentityReset(ResetNotification(oldId, result.engine.identityId, result.revokedRelationships))
        try { store.clearResetJournal() } catch (_: Exception) { /* redelivered later; listener must be idempotent */ }
        pruneKeysQuietly(store, protector)
        return result.engine
    }

    /**
     * Redelivers a reset notification whose delivery was interrupted. Returns true if one was
     * delivered. A journal for a reset that never committed (identity unchanged) is discarded.
     * [listener] must be idempotent.
     */
    @JvmStatic
    @Throws(E2eeException::class)
    public fun deliverPendingResetNotification(store: AndroidSqliteSecurityStore, listener: ResetListener): Boolean {
        val j = try { store.readResetJournal() } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read reset journal", e)
        } ?: return false
        val current = try {
            store.inTransaction { t -> t.readIdentity()?.let { WireCodec.identityId(it.x25519Public, it.ed25519Public) } }
        } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read identity", e)
        }
        if (current == null || current.contentEquals(j.oldIdentityId)) {
            store.clearResetJournal() // the reset did not commit
            return false
        }
        val oldId = if (j.oldIdentityId.isEmpty()) null else IdentityId(j.oldIdentityId)
        listener.onIdentityReset(ResetNotification(oldId, IdentityId(current), j.relationships.map { RelationshipId(it) }))
        store.clearResetJournal()
        return true
    }

    /**
     * Deletes wrapping keys of [protector]'s namespace not used by the store's committed identity.
     * Does nothing if the store has no identity. Do not run concurrently with initialize/reset.
     */
    @JvmStatic
    @Throws(E2eeException::class, KeystoreKeyException::class)
    public fun pruneUnusedKeys(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector): List<String> {
        val blob = try { store.inTransaction { it.readIdentity()?.protectedPrivateKeys } } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read identity", e)
        } ?: return emptyList()
        if (protector.aliasOf(blob) == null) return emptyList() // not ours / malformed: never delete blindly
        return protector.deleteKeysExcept(blob)
    }

    private fun pruneKeysQuietly(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector) {
        try { pruneUnusedKeys(store, protector) } catch (_: Exception) { /* orphan keys are harmless; retried later */ }
    }
}

/** Receives reset notifications (transport/route cleanup). Must be idempotent. */
public fun interface ResetListener {
    @Throws(Exception::class)
    public fun onIdentityReset(notification: ResetNotification)
}

public class ResetNotification(
    /** The identity that was retired, or null if the store had none. */
    public val oldIdentityId: IdentityId?,
    public val newIdentityId: IdentityId,
    /** Relationships that were ACTIVE before the reset and are now gone (peers must re-pair). */
    public val revokedRelationships: List<RelationshipId>,
) {
    override fun toString(): String = "ResetNotification(${revokedRelationships.size} relationships)"
}

/** Load failure with the core [category] and, when key protection failed, the typed [keyFailure]. */
public class IdentityLoadException(
    public val category: ErrorCategory,
    public val keyFailure: KeystoreKeyException?,
    cause: E2eeException,
) : Exception("$category" + (keyFailure?.let { " (" + it.reason + ")" } ?: ""), cause) {
    /** Retry with backoff (temporarily unavailable storage or keystore, or authentication needed). */
    public val isTransient: Boolean
        get() = keyFailure?.reason?.permanent?.not() ?: (category == ErrorCategory.STORAGE_FAILURE || category == ErrorCategory.KEY_UNAVAILABLE)
}
