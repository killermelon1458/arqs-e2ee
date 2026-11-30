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
import us.voidpoint.arqs.e2ee.store.KeyProtector
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.TransactionBody

/**
 * Android lifecycle helpers around the core [E2ee] engine: typed (and confirmed) Keystore failures
 * on load, registry-based key cleanup after initialization/reset, a durable append-only reset
 * notification for transport cleanup, and a protector-namespace pin per store.
 * All methods block; call them off the main thread.
 */
public object AndroidE2ee {

    /** "Not found" observations needed before a missing wrapping key is confirmed as KEY_MISSING (AR-05). */
    public const val KEY_MISSING_OBSERVATIONS: Int = 3

    /** Minimum wall-clock span between the first and the confirming "not found" observation (AR-05). */
    public const val KEY_MISSING_MIN_SPAN_MILLIS: Long = 10 * 60_000L

    /** "Authentication required while unlocked" observations before KEY_INVALIDATION_SUSPECTED (AR-06). */
    public const val AUTH_SUSPECT_OBSERVATIONS: Int = 5

    /** Minimum wall-clock span of those observations (AR-06). */
    public const val AUTH_SUSPECT_MIN_SPAN_MILLIS: Long = 10 * 60_000L

    /**
     * A PENDING registry entry (key reserved, identity never committed) is considered abandoned
     * and its key deleted only when it is at least this old and not the committed identity's key
     * (AR-04). In-process races are excluded by the namespace lock; the age bound covers another
     * process that is still between key generation and commit.
     */
    public const val PENDING_KEY_ABANDON_MILLIS: Long = 24 * 3_600_000L

    private const val OBS_MISSING = "key_missing"
    private const val OBS_AUTH = "auth_unlocked"

    private val locks = java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.locks.ReentrantLock>()

    /** In-process lock per protector namespace around initialize / reset / prune (AR-04). */
    private inline fun <R> locked(namespace: String, block: () -> R): R {
        val l = locks.computeIfAbsent(namespace) { java.util.concurrent.locks.ReentrantLock() }
        l.lockInterruptibly()
        try { return block() } finally { l.unlock() }
    }

    private fun requireNamespace(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector) {
        val ok = try { store.bindNamespace(protector.namespace) } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read store namespace", e)
        }
        if (!ok) throw E2eeException(ErrorCategory.INVALID_ARGUMENT, "protector namespace does not match this store")
    }

    /** Protector view that records every new alias as PENDING in [store] before generating the key. */
    private fun reserving(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector, clock: E2eeClock, reserved: MutableList<String>) =
        object : KeyProtector {
            override fun wrap(plaintext: ByteArray, associatedData: ByteArray): ByteArray =
                protector.wrapReserving(plaintext, associatedData) { alias ->
                    store.reserveKeyAlias(alias, clock.wallMillis()); reserved += alias
                }
            override fun unwrap(wrapped: ByteArray, associatedData: ByteArray): ByteArray = protector.unwrap(wrapped, associatedData)
        }

    /** After a failed initialize/reset: delete keys this call reserved that provably never committed. */
    private fun abandonQuietly(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector, clock: E2eeClock, reserved: List<String>) {
        for (a in reserved) {
            try {
                if (store.abandonPendingAlias(a, clock.wallMillis())) { protector.deleteAlias(a); store.forgetKeyAlias(a) }
            } catch (_: Exception) { /* left PENDING/RETIRED: pruned later */ }
        }
    }

    /**
     * Loads the existing identity (never creates or regenerates keys). On failure throws
     * [IdentityLoadException] carrying the core category and, for key-protection failures, the
     * typed [KeystoreKeyException] (KEY_INVALIDATED, KEY_MISSING, TAMPERED, ...).
     *
     * A Keystore lookup that returns nothing is NOT immediately KEY_MISSING (AR-05): it is reported
     * as transient KEYSTORE_UNAVAILABLE ([KeystoreKeyException.keyNotFound]) and counted in the
     * store; KEY_MISSING (permanent) is reported once [KEY_MISSING_OBSERVATIONS] observations span at
     * least [KEY_MISSING_MIN_SPAN_MILLIS]. Likewise, repeated "authentication required" failures
     * while the device is unlocked escalate to KEY_INVALIDATION_SUSPECTED (AR-06). A successful
     * load clears both counters. **Apps must not reset on the first KEY_MISSING-like failure**:
     * reset only on a confirmed permanent reason, and only with the user's consent.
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
        try { requireNamespace(store, protector) } catch (e: E2eeException) { throw IdentityLoadException(e.category, null, e) }
        protector.takeLastFailure()
        val engine = try {
            E2ee.load(store, protector, config, clock)
        } catch (e: E2eeException) {
            val key = protector.takeLastFailure()
            throw escalate(store, protector, clock, e, key)
        }
        try { store.clearObservations() } catch (_: Exception) { /* retried at the next load */ }
        return engine
    }

    private fun escalate(
        store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector, clock: E2eeClock,
        e: E2eeException, key: KeystoreKeyException?,
    ): IdentityLoadException {
        if (key == null) return IdentityLoadException(e.category, null, e)
        val kind = when {
            key.keyNotFound -> OBS_MISSING
            key.authRequiredWhileUnlocked -> OBS_AUTH
            else -> return IdentityLoadException(e.category, key, e)
        }
        val alias = try { store.keyRegistrySnapshot().identityAlias } catch (_: Exception) { null }
            ?: return IdentityLoadException(e.category, key, e)
        val now = clock.wallMillis()
        val (count, first) = try { store.recordObservation(kind, alias, now) } catch (_: Exception) {
            return IdentityLoadException(e.category, key, e) // cannot persist: stay unconfirmed (transient)
        }
        val span = now - first
        return if (kind == OBS_MISSING && count >= KEY_MISSING_OBSERVATIONS && span >= KEY_MISSING_MIN_SPAN_MILLIS) {
            val typed = KeystoreKeyException(KeystoreKeyException.Reason.KEY_MISSING,
                "wrapping key missing (confirmed by $count observations)", key, keyNotFound = true)
            IdentityLoadException(ErrorCategory.IDENTITY_UNAVAILABLE, typed,
                E2eeException(ErrorCategory.IDENTITY_UNAVAILABLE, "private keys lost (wrapping key missing)", e))
        } else if (kind == OBS_AUTH && count >= AUTH_SUSPECT_OBSERVATIONS && span >= AUTH_SUSPECT_MIN_SPAN_MILLIS) {
            val typed = KeystoreKeyException(KeystoreKeyException.Reason.KEY_INVALIDATION_SUSPECTED,
                "authentication required while unlocked ($count observations)", key, authRequiredWhileUnlocked = true)
            IdentityLoadException(e.category, typed, e)
        } else IdentityLoadException(e.category, key, e)
    }

    /**
     * First initialization ([E2ee.initialize]) followed by registry-based key pruning
     * ([pruneUnusedKeys]). The new key is recorded PENDING in the store before it is generated and
     * ACTIVE in the transaction that commits the identity. Refuses a protector whose namespace
     * differs from the one pinned in the store.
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
    ): E2ee = locked(protector.namespace) {
        requireNamespace(store, protector)
        val reserved = ArrayList<String>()
        val e = try {
            E2ee.initialize(store, reserving(store, protector, clock, reserved), context, config, clock)
        } catch (x: Exception) {
            abandonQuietly(store, protector, clock, reserved)
            throw x
        }
        pruneQuietly(store, protector, clock)
        e
    }

    /**
     * Explicit reset (PROTOCOL_V1.md §5.1; core [E2ee.reset]): in one transaction every old pairing,
     * trust, replay, deferral and clock record is removed (all old relationships are disabled) and
     * a new identity with a NEW Keystore wrapping key is installed. Then [listener] is notified with
     * the relationships that were ACTIVE so the application can schedule transport cleanup, and the
     * old wrapping key is deleted.
     *
     * The notification is durable (AR-02): it is appended to the store's reset-notice journal IN the
     * reset transaction (so it exists if and only if the reset committed), and removed only after
     * [listener] returns. If the process dies or [listener] throws, call
     * [deliverPendingResetNotification] at the next start; a later reset never overwrites it.
     * Use this also to recover from a CONFIRMED KEY_INVALIDATED / KEY_MISSING / TAMPERED (no
     * automatic reset).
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
    ): E2ee = locked(protector.namespace) { resetUnlocked(store, protector, context, listener, config, clock) }

    /** [reset] without the in-process namespace lock (tests simulate a second process with it). */
    internal fun resetUnlocked(
        store: AndroidSqliteSecurityStore,
        protector: AndroidKeystoreKeyProtector,
        context: ApplicationContext,
        listener: ResetListener,
        config: E2eeConfig,
        clock: E2eeClock,
    ): E2ee {
        requireNamespace(store, protector)
        val journaling = JournalingStore(store, clock)
        val reserved = ArrayList<String>()
        val result = try {
            E2ee.reset(journaling, reserving(store, protector, clock, reserved), context, config, clock)
        } catch (x: Exception) {
            abandonQuietly(store, protector, clock, reserved)
            throw x
        }
        val n = journaling.notice ?: throw E2eeException(ErrorCategory.STORAGE_FAILURE, "reset committed without a notification record")
        val oldId = if (n.oldIdentityId.isEmpty()) null else IdentityId(n.oldIdentityId)
        listener.onIdentityReset(ResetNotification(oldId, result.engine.identityId, result.revokedRelationships))
        try { deleteNotice(store, n.seq) } catch (_: Exception) { /* redelivered later; listener must be idempotent */ }
        pruneQuietly(store, protector, clock)
        return result.engine
    }

    private class Notice(val seq: Long, val oldIdentityId: ByteArray)

    /**
     * Pass-through [SecurityStore] for ONE [E2ee.reset]: the transaction that replaces the identity
     * also appends the reset notice (old identity, new identity, previously ACTIVE relationships).
     * After that transaction it is a plain pass-through (the returned engine keeps using it).
     */
    private class JournalingStore(private val inner: AndroidSqliteSecurityStore, private val clock: E2eeClock) : SecurityStore {
        @Volatile var notice: Notice? = null

        override fun <T> inTransaction(body: TransactionBody<T>): T {
            if (notice != null) return inner.inTransaction(body)
            var pending: Notice? = null
            val r = inner.inTransaction { t ->
                pending = null
                val before = t.readIdentity()?.let { WireCodec.identityId(it.x25519Public, it.ed25519Public) }
                val active = t.listRelationships().filter { it.state == RelationshipState.ACTIVE }.map { it.relationshipId }
                val out = body.run(t)
                val after = t.readIdentity()?.let { WireCodec.identityId(it.x25519Public, it.ed25519Public) }
                if (after != null && (before == null || !before.contentEquals(after))) {
                    val tx = t as SqliteStoreTransaction
                    val old = before ?: ByteArray(0)
                    tx.appendResetNotice(old, after, active, clock.wallMillis())
                    val seq = tx.sql0.query("SELECT last_insert_rowid()", emptyArray()).use { c -> c.moveToFirst(); c.getLong(0) }
                    pending = Notice(seq, old)
                }
                out
            }
            pending?.let { notice = it }
            return r
        }
    }

    private fun deleteNotice(store: AndroidSqliteSecurityStore, seq: Long) = store.deleteResetNotice(seq)

    /**
     * Redelivers reset notifications whose delivery was interrupted, oldest first, removing each
     * one only after [listener] returned. Returns true if at least one was delivered. Notices exist
     * only for resets that committed. [listener] must be idempotent.
     */
    @JvmStatic
    @Throws(E2eeException::class)
    public fun deliverPendingResetNotification(store: AndroidSqliteSecurityStore, listener: ResetListener): Boolean {
        val notices = try { store.readResetNotices() } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read reset journal", e)
        }
        for (n in notices) {
            val oldId = if (n.oldIdentityId.isEmpty()) null else IdentityId(n.oldIdentityId)
            listener.onIdentityReset(ResetNotification(oldId, IdentityId(n.newIdentityId), n.relationships.map { RelationshipId(it) }))
            try { store.deleteResetNotice(n.seq) } catch (e: Exception) {
                throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot clear reset journal", e)
            }
        }
        return notices.isNotEmpty()
    }

    /**
     * Deletes wrapping keys that THIS store's key registry recorded as RETIRED (replaced by a
     * committed reset), or as PENDING for at least [PENDING_KEY_ABANDON_MILLIS] without ever being
     * committed (AR-03/AR-04). Never deletes by "every alias except mine", so other identities or
     * stores sharing the namespace, and a concurrent reset's not-yet-committed key, are safe. A
     * no-op if the committed identity's key is outside [protector]'s namespace. Keys created before
     * the registry existed (schema v1) are never deleted. Returns the deleted aliases.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(E2eeException::class, KeystoreKeyException::class)
    public fun pruneUnusedKeys(
        store: AndroidSqliteSecurityStore,
        protector: AndroidKeystoreKeyProtector,
        clock: E2eeClock = E2eeClock.system(),
    ): List<String> = locked(protector.namespace) { pruneUnlocked(store, protector, clock) }

    private fun pruneUnlocked(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector, clock: E2eeClock): List<String> {
        requireNamespace(store, protector)
        val snap = try { store.keyRegistrySnapshot() } catch (e: Exception) {
            throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot read key registry", e)
        }
        val current = snap.identityAlias
        // Identity present but its key is unparseable or outside this namespace: never delete anything.
        if (snap.hasIdentity && (current == null || !protector.ownsAlias(current))) return emptyList()
        val now = clock.wallMillis()
        val removed = ArrayList<String>()
        for (k in snap.keys) {
            if (k.alias == current || !protector.ownsAlias(k.alias)) continue
            val eligible = when (k.state) {
                AndroidSqliteSecurityStore.KeyState.RETIRED -> true
                AndroidSqliteSecurityStore.KeyState.PENDING -> now >= k.createdMillis && now - k.createdMillis >= PENDING_KEY_ABANDON_MILLIS
                AndroidSqliteSecurityStore.KeyState.ACTIVE -> false
            }
            if (!eligible) continue
            if (k.state == AndroidSqliteSecurityStore.KeyState.PENDING) {
                // Re-check under the store's write lock that it is still uncommitted.
                val ok = try { store.abandonPendingAlias(k.alias, now) } catch (e: Exception) {
                    throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot update key registry", e)
                }
                if (!ok) continue
            }
            protector.deleteAlias(k.alias)
            try { store.forgetKeyAlias(k.alias) } catch (e: Exception) {
                throw E2eeException(ErrorCategory.STORAGE_FAILURE, "cannot update key registry", e)
            }
            removed += k.alias
        }
        return removed
    }

    private fun pruneQuietly(store: AndroidSqliteSecurityStore, protector: AndroidKeystoreKeyProtector, clock: E2eeClock) {
        // Callers already hold the namespace lock (or, in tests, deliberately simulate another process).
        try { pruneUnlocked(store, protector, clock) } catch (_: Exception) { /* orphan keys are harmless; retried later */ }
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
