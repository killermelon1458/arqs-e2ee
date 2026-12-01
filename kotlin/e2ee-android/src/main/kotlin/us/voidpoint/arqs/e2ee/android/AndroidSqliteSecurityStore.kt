package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.database.Cursor
import android.database.SQLException
import android.database.sqlite.SQLiteAccessPermException
import android.database.sqlite.SQLiteCantOpenDatabaseException
import android.database.sqlite.SQLiteConstraintException
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import android.database.sqlite.SQLiteDiskIOException
import android.database.sqlite.SQLiteFullException
import android.database.sqlite.SQLiteReadOnlyDatabaseException
import us.voidpoint.arqs.e2ee.store.ClockRecord
import us.voidpoint.arqs.e2ee.store.DeferralRecord
import us.voidpoint.arqs.e2ee.store.IdentityRecord
import us.voidpoint.arqs.e2ee.store.InvitationRecord
import us.voidpoint.arqs.e2ee.store.InvitationState
import us.voidpoint.arqs.e2ee.store.RelationshipRecord
import us.voidpoint.arqs.e2ee.store.RelationshipState
import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.ReplayRecord
import us.voidpoint.arqs.e2ee.store.ResponderRecord
import us.voidpoint.arqs.e2ee.store.ResponderState
import us.voidpoint.arqs.e2ee.store.Role
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.StoreTransaction
import us.voidpoint.arqs.e2ee.store.TerminalReason
import us.voidpoint.arqs.e2ee.store.TransactionBody
import java.io.Closeable
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap

/**
 * Durable, transactional [SecurityStore] on SQLite for ONE local identity (PROTOCOL_V1.md §§9, 11).
 *
 * Two deployment modes:
 *  1. **Standalone** ([openStandalone]): a dedicated database file in app-private
 *     `noBackupFilesDir/arqs-e2ee/` (excluded from Auto Backup by the platform; also exclude it from
 *     device-to-device transfer with the shipped rules). Rollback journal with `synchronous=FULL`.
 *     Application tables written from an `AcceptanceHandler` via [SqliteStoreTransaction.sql] live
 *     in the same file and commit atomically with the replay record.
 *  2. **Shared** ([SupportSqliteStores.create] / [forFrameworkDatabase]): `arqs_e2ee_*` tables inside
 *     the application's own database (e.g. Room), with the application's [TransactionRunner], so the
 *     acceptance and the application's own writes are ONE transaction. The application is then
 *     responsible for excluding that whole database from backup/transfer and for its durability
 *     settings (see README).
 *
 * Isolation: every [inTransaction] is one SQLite transaction on a single connection. The default
 * runner uses an EXCLUSIVE transaction; Room's `runInTransaction` uses IMMEDIATE (WAL) or EXCLUSIVE.
 * Either way writers are serialized, which satisfies the [SecurityStore] contract; the replay table
 * additionally has a PRIMARY KEY on the replay key. Nested use is REJECTED: calling the engine
 * while the same thread already holds a transaction on this connection throws
 * [StoreException.Kind.UNAVAILABLE] (Android nested transactions would otherwise silently roll back
 * the caller's outer transaction after an inner failure). Put application writes in the
 * `AcceptanceHandler` instead.
 *
 * Calls block on disk I/O; never use them on the main thread.
 */
public class AndroidSqliteSecurityStore private constructor(
    private val conn: SqlConnection,
    private val runner: TransactionRunner,
    private val closer: (() -> Unit)?,
    /** The database file, if known (for backup-exclusion checks). */
    public val databaseFile: File?,
) : SecurityStore, Closeable {
    @Volatile private var closed = false

    override fun <T> inTransaction(body: TransactionBody<T>): T {
        if (closed) throw StoreException(StoreException.Kind.UNAVAILABLE, "store closed")
        val nested = try { conn.inTransaction() } catch (e: SQLException) { throw map(e) }
        if (nested) {
            throw StoreException(StoreException.Kind.UNAVAILABLE, "security store transaction must not be nested in an application transaction")
        }
        var token: ByteArray? = null
        val result = try {
            runner.runInTransaction(Callable {
                if (!conn.inTransaction()) throw StoreException(StoreException.Kind.UNAVAILABLE, "TransactionRunner did not open a transaction on the store connection")
                val tx = SqliteStoreTransaction(conn)
                try {
                    val r = body.run(tx)
                    // AR-01: a commit token in every writing transaction. Android's endTransaction
                    // silently ROLLS BACK when a nested (e.g. Room DAO) transaction failed and the
                    // failure was caught; the token's absence after the runner returns reveals that.
                    if (tx.wrote) {
                        val t = ByteArray(16).also { random.nextBytes(it) }
                        try {
                            conn.insert("INSERT INTO ${T}commit_token (token, created_ms) VALUES (?, ?)", arrayOf(t, System.currentTimeMillis()))
                        } catch (e: SQLException) { throw map(e) }
                        token = t
                    }
                    r
                } finally { tx.open = false }
            })
        } catch (e: SQLException) {
            throw map(e) // commit/begin failures; body SQL errors are mapped inside the transaction
        }
        val t = token ?: return result
        // A NEW statement (autocommit) after the runner returned: 1 row = committed, 0 = rolled back.
        val deleted = try {
            conn.update("DELETE FROM ${T}commit_token WHERE token = ?", arrayOf(t))
        } catch (e: SQLException) {
            // Outcome unknown: report a transient failure (the caller retries; acceptance becomes DUPLICATE).
            throw StoreException(StoreException.Kind.UNAVAILABLE, "cannot confirm commit", map(e))
        }
        if (deleted != 1) throw StoreException(StoreException.Kind.UNAVAILABLE, "transaction silently rolled back")
        return result
    }

    /** Durability/diagnostic values of the connection (e.g. `synchronous`, `journal_mode`). */
    public fun pragma(name: String): String? {
        require(Regex("[a-z_]{1,40}").matches(name)) { "pragma name" }
        return try {
            conn.query("PRAGMA $name", emptyArray()).use { c -> if (c.moveToFirst()) c.getString(0) else null }
        } catch (e: SQLException) { throw map(e) }
    }

    override fun close() {
        if (closed) return
        closed = true
        closer?.invoke()
    }

    override fun toString(): String = "AndroidSqliteSecurityStore(<redacted>)"

    // ---------------------------------------------------------------- reset notification journal (AR-02)

    internal class ResetNotice(val seq: Long, val oldIdentityId: ByteArray, val newIdentityId: ByteArray, val relationships: List<ByteArray>, val createdMillis: Long)

    internal fun readResetNotices(): List<ResetNotice> = inTransaction { t ->
        (t as SqliteStoreTransaction).sql0.query("SELECT seq, old_identity_id, new_identity_id, relationships, created_ms FROM ${T}reset_notice ORDER BY seq", emptyArray()).use { c ->
            val out = ArrayList<ResetNotice>()
            while (c.moveToNext()) out += ResetNotice(c.getLong(0), c.getBlob(1), c.getBlob(2), unpackIds(c.getBlob(3)), c.getLong(4))
            out
        }
    }

    internal fun deleteResetNotice(seq: Long) = inTransaction { t ->
        (t as SqliteStoreTransaction).markWrite()
        t.sql0.update("DELETE FROM ${T}reset_notice WHERE seq = ?", arrayOf(seq))
    }

    // ---------------------------------------------------------------- key registry (AR-03/AR-04)

    internal enum class KeyState { PENDING, ACTIVE, RETIRED }

    internal class RegisteredKey(val alias: String, val state: KeyState, val createdMillis: Long)

    /** Records [alias] as PENDING in its own committed transaction, BEFORE the key is generated. */
    internal fun reserveKeyAlias(alias: String, nowMillis: Long) = inTransaction { t ->
        (t as SqliteStoreTransaction).markWrite()
        t.sql0.insert("INSERT INTO ${T}key_registry (alias, state, created_ms, updated_ms) VALUES (?, 'PENDING', ?, ?)", arrayOf<Any?>(alias, nowMillis, nowMillis))
    }

    internal class RegistrySnapshot(val hasIdentity: Boolean, val identityAlias: String?, val keys: List<RegisteredKey>)

    /** Whether an identity exists, its key alias (null if none or malformed blob) and all registry rows, read atomically. */
    internal fun keyRegistrySnapshot(): RegistrySnapshot = inTransaction { t ->
        val tx = t as SqliteStoreTransaction
        val id = t.readIdentity()
        val alias = id?.let { AndroidKeystoreKeyProtector.Blob.parse(it.protectedPrivateKeys)?.alias }
        val rows = tx.sql0.query("SELECT alias, state, created_ms FROM ${T}key_registry ORDER BY created_ms", emptyArray()).use { c ->
            val out = ArrayList<RegisteredKey>()
            while (c.moveToNext()) {
                val st = try { KeyState.valueOf(c.getString(1)) } catch (e: IllegalArgumentException) { throw StoreException(StoreException.Kind.CORRUPT, "key registry malformed") }
                out += RegisteredKey(c.getString(0), st, c.getLong(2))
            }
            out
        }
        RegistrySnapshot(id != null, alias, rows)
    }

    /**
     * Marks [alias] RETIRED if (and only if) it is still PENDING and not the committed identity's
     * alias: the identity commit sets ACTIVE in the same transaction, so PENDING proves the key
     * protects nothing that committed. Returns true if it is now safe to delete the key.
     */
    internal fun abandonPendingAlias(alias: String, nowMillis: Long): Boolean = inTransaction { t ->
        val tx = t as SqliteStoreTransaction
        val current = t.readIdentity()?.let { AndroidKeystoreKeyProtector.Blob.parse(it.protectedPrivateKeys)?.alias }
        if (current == alias) return@inTransaction false
        tx.markWrite()
        tx.sql0.update("UPDATE ${T}key_registry SET state = 'RETIRED', updated_ms = ? WHERE alias = ? AND state = 'PENDING'", arrayOf<Any?>(nowMillis, alias)) == 1
    }

    /** Removes a registry row after its Keystore key was deleted (only RETIRED/PENDING rows, never ACTIVE). */
    internal fun forgetKeyAlias(alias: String) = inTransaction { t ->
        (t as SqliteStoreTransaction).markWrite()
        t.sql0.update("DELETE FROM ${T}key_registry WHERE alias = ? AND state <> 'ACTIVE'", arrayOf(alias))
    }

    // ---------------------------------------------------------------- attributes (namespace, observations)

    internal fun readAttr(k: String): String? = inTransaction { t -> (t as SqliteStoreTransaction).attr(k) }

    /**
     * Pins the protector namespace in the store (AR-03). First use records it; a store whose
     * identity blob names a key outside [namespace] (pre-registry store) or a different pinned
     * namespace is refused.
     */
    internal fun bindNamespace(namespace: String): Boolean = inTransaction { t ->
        val tx = t as SqliteStoreTransaction
        val pinned = tx.attr(ATTR_NAMESPACE)
        if (pinned != null) return@inTransaction pinned == namespace
        val alias = t.readIdentity()?.let { AndroidKeystoreKeyProtector.Blob.parse(it.protectedPrivateKeys)?.alias }
        if (alias != null && !alias.startsWith(AndroidKeystoreKeyProtector.aliasPrefix(namespace))) return@inTransaction false
        tx.setAttr(ATTR_NAMESPACE, namespace)
        true
    }

    /** One persisted failure observation of [kind] for [alias]: returns (count, firstMillis) after recording it. */
    internal fun recordObservation(kind: String, alias: String, nowMillis: Long): Pair<Int, Long> = inTransaction { t ->
        val tx = t as SqliteStoreTransaction
        val key = "obs.$kind"
        val parts = tx.attr(key)?.split('|')
        var count = 0
        var first = nowMillis
        if (parts != null && parts.size == 3 && parts[0] == alias) {
            count = parts[1].toIntOrNull() ?: 0
            first = parts[2].toLongOrNull() ?: nowMillis
            if (first > nowMillis) first = nowMillis // wall clock moved back: restart the span conservatively
        }
        count += 1
        tx.setAttr(key, "$alias|$count|$first")
        count to first
    }

    /** Clears failure observations (after a successful load). Read-only if there are none. */
    internal fun clearObservations() = inTransaction { t ->
        val tx = t as SqliteStoreTransaction
        val n = tx.sql0.query("SELECT COUNT(*) FROM ${T}attr WHERE k LIKE 'obs.%'", emptyArray()).use { c -> c.moveToFirst(); c.getLong(0) }
        if (n > 0) { tx.markWrite(); tx.sql0.update("DELETE FROM ${T}attr WHERE k LIKE 'obs.%'", emptyArray()) }
    }

    public companion object {
        internal const val T = "arqs_e2ee_"
        /**
         * Schema version 3: deferral monotonic anchor (Draft Revision 5, §8.2 rule 7). Version 2 added
         * commit tokens, key registry, attributes and append-only reset notices.
         */
        public const val SCHEMA_VERSION: Long = 3
        internal const val ATTR_NAMESPACE = "keystore_namespace"
        private val random = java.security.SecureRandom()
        private val openFiles = ConcurrentHashMap<String, Boolean>()
        private val NAME = Regex("[A-Za-z0-9_-]{1,64}")

        /** Directory of standalone stores: `noBackupFilesDir/arqs-e2ee`. */
        @JvmStatic
        public fun standaloneDirectory(context: Context): File = File(context.applicationContext.noBackupFilesDir, "arqs-e2ee")

        /**
         * Opens (creating if absent) the standalone store `noBackupFilesDir/arqs-e2ee/<name>.db`.
         * Only one open instance per file per process is allowed; share it. Blocks.
         */
        @JvmStatic
        @JvmOverloads
        @Throws(StoreException::class)
        public fun openStandalone(context: Context, name: String = "security"): AndroidSqliteSecurityStore {
            require(NAME.matches(name)) { "name must match ${NAME.pattern}" }
            val dir = standaloneDirectory(context)
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) {
                throw StoreException(StoreException.Kind.UNAVAILABLE, "cannot create store directory")
            }
            return openStandalone(File(dir, "$name.db"))
        }

        /** Opens (creating if absent) a standalone store at an explicit app-private [file]. Blocks. */
        @JvmStatic
        @Throws(StoreException::class)
        public fun openStandalone(file: File): AndroidSqliteSecurityStore {
            val key = file.canonicalPath
            if (openFiles.putIfAbsent(key, true) != null) {
                throw StoreException(StoreException.Kind.UNAVAILABLE, "store already open in this process; share the instance")
            }
            var db: SQLiteDatabase? = null
            try {
                db = SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.CREATE_IF_NECESSARY)
                // Durable commit before acceptance is reported (§9): rollback journal + FULL sync.
                db.execSQL("PRAGMA synchronous = FULL")
                val d = db
                val conn = FrameworkSqlConnection(d)
                return create(conn, conn.runner, { try { d.close() } finally { openFiles.remove(key) } }, file)
            } catch (e: Throwable) {
                try { db?.close() } catch (_: Throwable) {}
                openFiles.remove(key)
                if (e is StoreException) throw e
                if (e is SQLException) throw map(e)
                throw StoreException(StoreException.Kind.UNAVAILABLE, "cannot open store", e)
            }
        }

        /**
         * Store whose tables live in an existing framework database the application owns (it closes
         * it). [runner] defaults to an EXCLUSIVE transaction on [db]. Blocks.
         */
        @JvmStatic
        @JvmOverloads
        @Throws(StoreException::class)
        public fun forFrameworkDatabase(db: SQLiteDatabase, runner: TransactionRunner? = null): AndroidSqliteSecurityStore {
            val conn = FrameworkSqlConnection(db)
            return create(conn, runner ?: conn.runner, null, db.path?.let { File(it) })
        }

        internal fun create(conn: SqlConnection, runner: TransactionRunner, closer: (() -> Unit)?, databaseFile: File?): AndroidSqliteSecurityStore {
            val s = AndroidSqliteSecurityStore(conn, runner, closer, databaseFile)
            s.inTransaction { t -> (t as SqliteStoreTransaction).markWrite(); ensureSchema(conn) }
            return s
        }

        /**
         * The statements that create the current schema (idempotent; `CREATE ... IF NOT EXISTS`, so
         * they do not alter existing tables — opening a store applies the version migrations).
         */
        @JvmStatic
        public fun schemaStatements(): List<String> = listOf(
            "CREATE TABLE IF NOT EXISTS ${T}meta (k TEXT PRIMARY KEY NOT NULL, v INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS ${T}identity (id INTEGER PRIMARY KEY CHECK (id = 1), context TEXT NOT NULL, " +
                "x25519 BLOB NOT NULL, ed25519 BLOB NOT NULL, protected_keys BLOB NOT NULL, created_ms INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS ${T}clock (id INTEGER PRIMARY KEY CHECK (id = 1), high_water_ms INTEGER NOT NULL, " +
                "epoch INTEGER NOT NULL, awaiting_ack INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS ${T}invitation (invitation_id BLOB PRIMARY KEY NOT NULL, context TEXT NOT NULL, " +
                "artifact BLOB NOT NULL, created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, lifetime_ms INTEGER NOT NULL, " +
                "mono_domain TEXT, mono_created_ns INTEGER NOT NULL, state TEXT NOT NULL, terminal_reason TEXT NOT NULL, " +
                "accepted_response BLOB, relationship_id BLOB)",
            "CREATE TABLE IF NOT EXISTS ${T}responder (invitation_hash BLOB PRIMARY KEY NOT NULL, initiator_identity_id BLOB NOT NULL, " +
                "context TEXT NOT NULL, invitation_id BLOB NOT NULL, invitation BLOB NOT NULL, response BLOB NOT NULL, " +
                "relationship_id BLOB NOT NULL, state TEXT NOT NULL, UNIQUE (initiator_identity_id, context, invitation_id))",
            "CREATE TABLE IF NOT EXISTS ${T}relationship (relationship_id BLOB PRIMARY KEY NOT NULL, peer_identity_id BLOB NOT NULL, " +
                "peer_x25519 BLOB NOT NULL, peer_ed25519 BLOB NOT NULL, context TEXT NOT NULL, profile TEXT NOT NULL, role TEXT NOT NULL, " +
                "state TEXT NOT NULL, created_ms INTEGER NOT NULL, revoked_ms INTEGER NOT NULL)",
            // Defence in depth (SecurityStore contract): at most one ACTIVE relationship per peer.
            // The engine revokes a replaced relationship before writing the new one.
            "CREATE UNIQUE INDEX IF NOT EXISTS ${T}one_active_per_peer ON ${T}relationship (peer_identity_id) WHERE state = 'ACTIVE'",
            "CREATE TABLE IF NOT EXISTS ${T}replay (relationship_id BLOB NOT NULL, sender_identity_id BLOB NOT NULL, " +
                "message_id BLOB NOT NULL, content_digest BLOB NOT NULL, PRIMARY KEY (relationship_id, sender_identity_id, message_id))",
            "CREATE TABLE IF NOT EXISTS ${T}deferral (digest BLOB PRIMARY KEY NOT NULL, ciphertext BLOB, size_bytes INTEGER NOT NULL, " +
                "first_receipt_ms INTEGER NOT NULL, deadline_ms INTEGER NOT NULL, eligible BLOB NOT NULL, terminal INTEGER NOT NULL, " +
                "mono_domain TEXT, mono_receipt_ns INTEGER NOT NULL DEFAULT 0)",
            // AR-01: commit tokens (one per writing transaction, deleted right after commit).
            "CREATE TABLE IF NOT EXISTS ${T}commit_token (token BLOB PRIMARY KEY NOT NULL, created_ms INTEGER NOT NULL)",
            // AR-03/AR-04: Keystore aliases this store created (PENDING -> ACTIVE -> RETIRED -> deleted).
            "CREATE TABLE IF NOT EXISTS ${T}key_registry (alias TEXT PRIMARY KEY NOT NULL, state TEXT NOT NULL, " +
                "created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS ${T}attr (k TEXT PRIMARY KEY NOT NULL, v TEXT NOT NULL)",
            // AR-02: append-only reset notifications, written in the reset transaction itself.
            "CREATE TABLE IF NOT EXISTS ${T}reset_notice (seq INTEGER PRIMARY KEY AUTOINCREMENT, old_identity_id BLOB NOT NULL, " +
                "new_identity_id BLOB NOT NULL, relationships BLOB NOT NULL, created_ms INTEGER NOT NULL)",
        )

        private fun ensureSchema(conn: SqlConnection) {
            for (s in schemaStatements()) conn.execute(s, emptyArray())
            val v = conn.query("SELECT v FROM ${T}meta WHERE k = 'schema_version'", emptyArray()).use { c ->
                if (c.moveToFirst()) c.getLong(0) else null
            }
            when {
                v == null -> conn.insert("INSERT INTO ${T}meta (k, v) VALUES ('schema_version', ?)", arrayOf(SCHEMA_VERSION))
                v == 1L -> { migrateFromV1(conn); migrateFromV2(conn) }
                v == 2L -> migrateFromV2(conn)
                v != SCHEMA_VERSION -> throw StoreException(StoreException.Kind.CORRUPT, "unsupported security store schema version")
            }
            // Stale tokens (a crash between commit and token deletion) are harmless; drop old ones.
            conn.update("DELETE FROM ${T}commit_token WHERE created_ms < ?", arrayOf(System.currentTimeMillis() - 86_400_000L))
        }

        /**
         * v1 -> v2. The v1 single-row reset journal is converted into a notice only if its reset
         * committed (the identity changed); v1 wrapping keys are not in the registry and are
         * therefore never pruned (a leak, never a wrong deletion). The current identity's alias is
         * registered ACTIVE.
         */
        private fun migrateFromV1(conn: SqlConnection) {
            val hasJournal = conn.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = '${T}reset_journal'", emptyArray()).use { it.moveToFirst() }
            val identity = conn.query("SELECT x25519, ed25519, protected_keys FROM ${T}identity WHERE id = 1", emptyArray()).use { c ->
                if (c.moveToFirst()) Triple(c.getBlob(0), c.getBlob(1), c.getBlob(2)) else null
            }
            if (hasJournal) {
                conn.query("SELECT old_identity_id, relationships, created_ms FROM ${T}reset_journal WHERE id = 1", emptyArray()).use { c ->
                    if (c.moveToFirst() && identity != null) {
                        val current = us.voidpoint.arqs.e2ee.codec.WireCodec.identityId(identity.first, identity.second)
                        if (!current.contentEquals(c.getBlob(0))) {
                            conn.insert("INSERT INTO ${T}reset_notice (old_identity_id, new_identity_id, relationships, created_ms) VALUES (?, ?, ?, ?)",
                                arrayOf(c.getBlob(0), current, c.getBlob(1), c.getLong(2)))
                        }
                    }
                }
                conn.execute("DROP TABLE ${T}reset_journal", emptyArray())
            }
            identity?.third?.let { AndroidKeystoreKeyProtector.Blob.parse(it)?.alias }?.let { alias ->
                val now = System.currentTimeMillis()
                conn.update("DELETE FROM ${T}key_registry WHERE alias = ?", arrayOf(alias))
                conn.insert("INSERT INTO ${T}key_registry (alias, state, created_ms, updated_ms) VALUES (?, 'ACTIVE', ?, ?)", arrayOf<Any?>(alias, now, now))
            }
            conn.update("UPDATE ${T}meta SET v = ? WHERE k = 'schema_version'", arrayOf(2L))
        }

        /**
         * v2 -> v3: adds the deferral monotonic anchor. Existing entries get no anchor (NULL domain):
         * they end by wall-clock evidence only, or at once while the wall clock is unusable (§8.2 rule 7).
         */
        private fun migrateFromV2(conn: SqlConnection) {
            val cols = conn.query("PRAGMA table_info(${T}deferral)", emptyArray()).use { c ->
                val names = HashSet<String>()
                while (c.moveToNext()) names += c.getString(1)
                names
            }
            if ("mono_domain" !in cols) conn.execute("ALTER TABLE ${T}deferral ADD COLUMN mono_domain TEXT", emptyArray())
            if ("mono_receipt_ns" !in cols) {
                conn.execute("ALTER TABLE ${T}deferral ADD COLUMN mono_receipt_ns INTEGER NOT NULL DEFAULT 0", emptyArray())
            }
            conn.update("UPDATE ${T}meta SET v = ? WHERE k = 'schema_version'", arrayOf(SCHEMA_VERSION))
        }

        internal fun map(e: SQLException): StoreException = when (e) {
            is SQLiteFullException -> StoreException(StoreException.Kind.EXHAUSTED, "storage full", e)
            is SQLiteDatabaseCorruptException -> StoreException(StoreException.Kind.CORRUPT, "database corrupt", e)
            is SQLiteCantOpenDatabaseException, is SQLiteAccessPermException, is SQLiteReadOnlyDatabaseException,
            is SQLiteDiskIOException -> StoreException(StoreException.Kind.UNAVAILABLE, "database unavailable", e)
            else -> StoreException(StoreException.Kind.UNAVAILABLE, "database operation failed", e)
        }

        internal fun packIds(ids: List<ByteArray>): ByteArray {
            var n = 0
            for (i in ids) { require(i.size <= 0xffff); n += 2 + i.size }
            val out = ByteArray(n)
            var o = 0
            for (i in ids) {
                out[o++] = (i.size ushr 8).toByte(); out[o++] = i.size.toByte()
                System.arraycopy(i, 0, out, o, i.size); o += i.size
            }
            return out
        }

        internal fun unpackIds(b: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var o = 0
            while (o < b.size) {
                if (o + 2 > b.size) throw StoreException(StoreException.Kind.CORRUPT, "corrupt id list")
                val len = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff); o += 2
                if (o + len > b.size) throw StoreException(StoreException.Kind.CORRUPT, "corrupt id list")
                out += b.copyOfRange(o, o + len); o += len
            }
            return out
        }
    }
}

/**
 * The [StoreTransaction] handed to the engine and to `AcceptanceHandler`s. Valid only during its
 * transaction. [sql] lets the application write its own tables in the same transaction.
 */
public class SqliteStoreTransaction internal constructor(private val conn: SqlConnection) : StoreTransaction {
    @Volatile internal var open = true

    /** True once anything may have been written (then the store verifies the commit, AR-01). */
    @Volatile internal var wrote = false

    internal fun markWrite() { wrote = true }

    /**
     * The transaction's connection, for application writes inside the same transaction. Using it
     * marks the transaction as writing, so its commit is verified (AR-01).
     */
    public val sql: SqlConnection get() { check(); wrote = true; return conn }

    /** Adapter-internal access that does not by itself mark the transaction as writing. */
    internal val sql0: SqlConnection get() { check(); return conn }

    internal fun attr(k: String): String? = op {
        one("SELECT v FROM ${t}attr WHERE k = ?", arrayOf(k)) { c -> c.str(0) }
    }

    internal fun setAttr(k: String, v: String) = op {
        wrote = true
        upsert("UPDATE ${t}attr SET v = ? WHERE k = ?", arrayOf(v, k), "INSERT INTO ${t}attr (k, v) VALUES (?, ?)", arrayOf(k, v))
    }

    /** Appends a reset notification row (AR-02); called inside the reset transaction. */
    internal fun appendResetNotice(oldIdentityId: ByteArray, newIdentityId: ByteArray, relationships: List<ByteArray>, createdMillis: Long) = op {
        wrote = true
        conn.insert("INSERT INTO ${t}reset_notice (old_identity_id, new_identity_id, relationships, created_ms) VALUES (?, ?, ?, ?)",
            arrayOf(oldIdentityId, newIdentityId, AndroidSqliteSecurityStore.packIds(relationships), createdMillis))
    }

    private fun check() { if (!open) throw IllegalStateException("transaction finished") }

    private inline fun <R> op(block: () -> R): R {
        check()
        return try { block() } catch (e: StoreException) { throw e } catch (e: SQLException) { throw AndroidSqliteSecurityStore.map(e) }
    }

    private fun corrupt(): Nothing = throw StoreException(StoreException.Kind.CORRUPT, "security record malformed")

    private fun Cursor.blob(i: Int, len: Int = -1): ByteArray {
        if (isNull(i)) corrupt()
        val b = getBlob(i) ?: corrupt()
        if (len >= 0 && b.size != len) corrupt()
        return b
    }

    private fun Cursor.blobOrNull(i: Int): ByteArray? = if (isNull(i)) null else getBlob(i)
    private fun Cursor.str(i: Int): String = if (isNull(i)) corrupt() else getString(i)

    private inline fun <reified E : Enum<E>> Cursor.enumOf(i: Int): E =
        try { enumValueOf<E>(str(i)) } catch (e: IllegalArgumentException) { corrupt() }

    private fun <R> list(sql: String, args: Array<out Any?>, row: (Cursor) -> R): List<R> =
        conn.query(sql, args).use { c -> val out = ArrayList<R>(); while (c.moveToNext()) out += row(c); out }

    private fun <R> one(sql: String, args: Array<out Any?>, row: (Cursor) -> R): R? =
        conn.query(sql, args).use { c -> if (c.moveToFirst()) row(c) else null }

    /** UPDATE by primary key, INSERT if absent (never `OR REPLACE`, which could delete other rows via UNIQUE). */
    private fun upsert(update: String, updateArgs: Array<Any?>, insert: String, insertArgs: Array<Any?>) {
        if (conn.update(update, updateArgs) == 0) conn.insert(insert, insertArgs)
    }

    private val t = AndroidSqliteSecurityStore.T

    // ---------------------------------------------------------------- identity / clock

    override fun readIdentity(): IdentityRecord? = op {
        one("SELECT context, x25519, ed25519, protected_keys, created_ms FROM ${t}identity WHERE id = 1", emptyArray()) { c ->
            IdentityRecord(c.str(0), c.blob(1, 32), c.blob(2, 32), c.blob(3), c.getLong(4))
        }
    }

    override fun writeIdentity(record: IdentityRecord): Unit = op {
        wrote = true
        // AR-03/AR-04 key registry, in the SAME transaction that commits the identity blob: the new
        // blob's alias becomes ACTIVE, a replaced blob's alias RETIRED (only RETIRED keys are pruned).
        val oldAlias = one("SELECT protected_keys FROM ${t}identity WHERE id = 1", emptyArray()) { c -> c.blobOrNull(0) }
            ?.let { AndroidKeystoreKeyProtector.Blob.parse(it)?.alias }
        val newAlias = AndroidKeystoreKeyProtector.Blob.parse(record.protectedPrivateKeys)?.alias
        val now = System.currentTimeMillis()
        if (oldAlias != null && oldAlias != newAlias) setKeyState(oldAlias, "RETIRED", now)
        if (newAlias != null) setKeyState(newAlias, "ACTIVE", now)
        conn.execute("DELETE FROM ${t}identity", emptyArray())
        conn.insert("INSERT INTO ${t}identity (id, context, x25519, ed25519, protected_keys, created_ms) VALUES (1, ?, ?, ?, ?, ?)",
            arrayOf(record.context, record.x25519Public, record.ed25519Public, record.protectedPrivateKeys, record.createdAtMillis))
    }

    private fun setKeyState(alias: String, state: String, now: Long) {
        upsert("UPDATE ${t}key_registry SET state = ?, updated_ms = ? WHERE alias = ?", arrayOf(state, now, alias),
            "INSERT INTO ${t}key_registry (alias, state, created_ms, updated_ms) VALUES (?, ?, ?, ?)", arrayOf(alias, state, now, now))
    }

    override fun readClock(): ClockRecord? = op {
        one("SELECT high_water_ms, epoch, awaiting_ack FROM ${t}clock WHERE id = 1", emptyArray()) { c ->
            ClockRecord(c.getLong(0), c.getLong(1), c.getLong(2) != 0L)
        }
    }

    override fun writeClock(record: ClockRecord): Unit = op {
        wrote = true
        upsert("UPDATE ${t}clock SET high_water_ms = ?, epoch = ?, awaiting_ack = ? WHERE id = 1",
            arrayOf(record.highWaterMillis, record.epoch, if (record.awaitingAcknowledgment) 1L else 0L),
            "INSERT INTO ${t}clock (id, high_water_ms, epoch, awaiting_ack) VALUES (1, ?, ?, ?)",
            arrayOf(record.highWaterMillis, record.epoch, if (record.awaitingAcknowledgment) 1L else 0L))
    }

    // ---------------------------------------------------------------- invitations

    private val invCols = "invitation_id, context, artifact, created_ms, expires_ms, lifetime_ms, mono_domain, mono_created_ns, " +
        "state, terminal_reason, accepted_response, relationship_id"

    private fun invitation(c: Cursor) = InvitationRecord(
        c.blob(0, 32), c.str(1), c.blob(2), c.getLong(3), c.getLong(4), c.getLong(5),
        if (c.isNull(6)) null else c.getString(6), c.getLong(7),
        c.enumOf<InvitationState>(8), c.enumOf<TerminalReason>(9), c.blobOrNull(10), c.blobOrNull(11),
    )

    override fun readInvitation(invitationId: ByteArray): InvitationRecord? = op {
        one("SELECT $invCols FROM ${t}invitation WHERE invitation_id = ?", arrayOf(invitationId), ::invitation)
    }

    override fun listInvitations(): List<InvitationRecord> = op {
        list("SELECT $invCols FROM ${t}invitation ORDER BY rowid", emptyArray(), ::invitation)
    }

    override fun writeInvitation(record: InvitationRecord): Unit = op {
        wrote = true
        val v = arrayOf<Any?>(record.context, record.artifactBytes, record.createdAtMillis, record.expiresAtMillis, record.lifetimeMillis,
            record.monotonicDomain, record.monotonicCreatedNanos, record.state.name, record.terminalReason.name,
            record.acceptedResponseBytes, record.relationshipId)
        upsert("UPDATE ${t}invitation SET context = ?, artifact = ?, created_ms = ?, expires_ms = ?, lifetime_ms = ?, mono_domain = ?, " +
            "mono_created_ns = ?, state = ?, terminal_reason = ?, accepted_response = ?, relationship_id = ? WHERE invitation_id = ?",
            arrayOf(*v, record.invitationId),
            "INSERT INTO ${t}invitation ($invCols) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(record.invitationId, *v))
    }

    // ---------------------------------------------------------------- responder records

    private val respCols = "invitation_hash, initiator_identity_id, context, invitation_id, invitation, response, relationship_id, state"

    private fun responder(c: Cursor) = ResponderRecord(
        c.blob(0, 32), c.blob(1, 32), c.str(2), c.blob(3, 32), c.blob(4), c.blob(5), c.blob(6, 32), c.enumOf<ResponderState>(7),
    )

    override fun readResponder(invitationHash: ByteArray): ResponderRecord? = op {
        one("SELECT $respCols FROM ${t}responder WHERE invitation_hash = ?", arrayOf(invitationHash), ::responder)
    }

    override fun findResponderByCollisionIndex(initiatorIdentityId: ByteArray, context: String, invitationId: ByteArray): ResponderRecord? = op {
        one("SELECT $respCols FROM ${t}responder WHERE initiator_identity_id = ? AND context = ? AND invitation_id = ?",
            arrayOf(initiatorIdentityId, context, invitationId), ::responder)
    }

    override fun listResponders(): List<ResponderRecord> = op {
        list("SELECT $respCols FROM ${t}responder ORDER BY rowid", emptyArray(), ::responder)
    }

    override fun writeResponder(record: ResponderRecord): Unit = op {
        wrote = true
        val v = arrayOf<Any?>(record.initiatorIdentityId, record.context, record.invitationId, record.invitationBytes,
            record.responseBytes, record.relationshipId, record.state.name)
        // A different hash with the same collision index violates the UNIQUE index -> exception, never a silent overwrite.
        upsert("UPDATE ${t}responder SET initiator_identity_id = ?, context = ?, invitation_id = ?, invitation = ?, response = ?, " +
            "relationship_id = ?, state = ? WHERE invitation_hash = ?",
            arrayOf(*v, record.invitationHash),
            "INSERT INTO ${t}responder ($respCols) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(record.invitationHash, *v))
    }

    // ---------------------------------------------------------------- relationships

    private val relCols = "relationship_id, peer_identity_id, peer_x25519, peer_ed25519, context, profile, role, state, created_ms, revoked_ms"

    private fun relationship(c: Cursor) = RelationshipRecord(
        c.blob(0, 32), c.blob(1, 32), c.blob(2, 32), c.blob(3, 32), c.str(4), c.str(5),
        c.enumOf<Role>(6), c.enumOf<RelationshipState>(7), c.getLong(8), c.getLong(9),
    )

    override fun readRelationship(relationshipId: ByteArray): RelationshipRecord? = op {
        one("SELECT $relCols FROM ${t}relationship WHERE relationship_id = ?", arrayOf(relationshipId), ::relationship)
    }

    override fun listRelationships(): List<RelationshipRecord> = op {
        list("SELECT $relCols FROM ${t}relationship ORDER BY rowid", emptyArray(), ::relationship)
    }

    override fun writeRelationship(record: RelationshipRecord): Unit = op {
        wrote = true
        val v = arrayOf<Any?>(record.peerIdentityId, record.peerX25519Public, record.peerEd25519Public, record.context, record.profile,
            record.role.name, record.state.name, record.createdAtMillis, record.revokedAtMillis)
        upsert("UPDATE ${t}relationship SET peer_identity_id = ?, peer_x25519 = ?, peer_ed25519 = ?, context = ?, profile = ?, " +
            "role = ?, state = ?, created_ms = ?, revoked_ms = ? WHERE relationship_id = ?",
            arrayOf(*v, record.relationshipId),
            "INSERT INTO ${t}relationship ($relCols) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(record.relationshipId, *v))
    }

    // ---------------------------------------------------------------- replay ledger

    override fun readReplay(relationshipId: ByteArray, senderIdentityId: ByteArray, messageId: ByteArray): ReplayRecord? = op {
        one("SELECT content_digest FROM ${t}replay WHERE relationship_id = ? AND sender_identity_id = ? AND message_id = ?",
            arrayOf(relationshipId, senderIdentityId, messageId)) { c -> ReplayRecord(relationshipId, senderIdentityId, messageId, c.blob(0, 32)) }
    }

    override fun insertReplay(record: ReplayRecord): Unit = op {
        wrote = true
        try {
            conn.insert("INSERT INTO ${t}replay (relationship_id, sender_identity_id, message_id, content_digest) VALUES (?, ?, ?, ?)",
                arrayOf(record.relationshipId, record.senderIdentityId, record.messageId, record.contentDigest))
        } catch (e: SQLiteConstraintException) {
            throw ReplayConflictException()
        }
    }

    override fun countReplays(): Long = op {
        one("SELECT COUNT(*) FROM ${t}replay", emptyArray()) { c -> c.getLong(0) } ?: 0L
    }

    // ---------------------------------------------------------------- deferrals

    override fun listDeferrals(): List<DeferralRecord> = op {
        list("SELECT digest, ciphertext, size_bytes, first_receipt_ms, deadline_ms, eligible, terminal, mono_domain, mono_receipt_ns " +
            "FROM ${t}deferral ORDER BY rowid", emptyArray()) { c ->
            DeferralRecord(c.blob(0, 32), c.blobOrNull(1), c.getLong(2), c.getLong(3), c.getLong(4),
                AndroidSqliteSecurityStore.unpackIds(c.blob(5)), c.getLong(6) != 0L,
                if (c.isNull(7)) null else c.getString(7), c.getLong(8))
        }
    }

    override fun writeDeferral(record: DeferralRecord): Unit = op {
        wrote = true
        val v = arrayOf<Any?>(record.ciphertext, record.sizeBytes, record.firstReceiptMillis, record.deadlineMillis,
            AndroidSqliteSecurityStore.packIds(record.eligibleInvitationIds), if (record.terminal) 1L else 0L,
            record.monotonicDomain, record.monotonicReceiptNanos)
        upsert("UPDATE ${t}deferral SET ciphertext = ?, size_bytes = ?, first_receipt_ms = ?, deadline_ms = ?, eligible = ?, terminal = ?, " +
            "mono_domain = ?, mono_receipt_ns = ? WHERE digest = ?",
            arrayOf(*v, record.digest),
            "INSERT INTO ${t}deferral (digest, ciphertext, size_bytes, first_receipt_ms, deadline_ms, eligible, terminal, mono_domain, mono_receipt_ns) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(record.digest, *v))
    }

    override fun deleteDeferral(digest: ByteArray): Unit = op {
        wrote = true
        conn.update("DELETE FROM ${t}deferral WHERE digest = ?", arrayOf(digest))
    }

    override fun clearAll(): Unit = op {
        wrote = true
        // The identity row is deleted in this transaction, so its key protects nothing once it commits.
        one("SELECT protected_keys FROM ${t}identity WHERE id = 1", emptyArray()) { c -> c.blobOrNull(0) }
            ?.let { AndroidKeystoreKeyProtector.Blob.parse(it)?.alias }
            ?.let { setKeyState(it, "RETIRED", System.currentTimeMillis()) }
        for (table in listOf("identity", "clock", "invitation", "responder", "relationship", "replay", "deferral")) {
            conn.execute("DELETE FROM $t$table", emptyArray())
        }
    }

    override fun toString(): String = "SqliteStoreTransaction"
}
