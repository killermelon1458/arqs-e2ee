package us.voidpoint.arqs.e2ee.android

import android.database.Cursor
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteProgram
import java.util.concurrent.Callable

/**
 * Factory for an [AndroidSqliteSecurityStore] whose tables live in an `androidx.sqlite`
 * [SupportSQLiteDatabase] — typically the application's own Room database, so that
 * [us.voidpoint.arqs.e2ee.E2ee.acceptVerified] and the application's DAO writes share ONE transaction.
 *
 * `androidx.sqlite` is a compileOnly dependency of the adapter: this class is usable only if the
 * application already depends on it (Room does). Kept separate so apps without it never load it.
 *
 * Room (2.7.x, SupportSQLite mode):
 * ```kotlin
 * val store = SupportSqliteStores.create(
 *     roomDb.openHelper.writableDatabase,
 *     object : TransactionRunner {
 *         override fun <T> runInTransaction(body: Callable<T>): T = roomDb.runInTransaction(body)
 *     })
 * ```
 * Both the store and Room then use the same connection; DAO calls made inside the
 * `AcceptanceHandler` join the acceptance transaction.
 */
public object SupportSqliteStores {
    /** Creates (if needed) the `arqs_e2ee_*` tables in [db] and returns a store using [runner]. Blocks. */
    @JvmStatic
    @Throws(us.voidpoint.arqs.e2ee.store.StoreException::class)
    public fun create(db: SupportSQLiteDatabase, runner: TransactionRunner): AndroidSqliteSecurityStore =
        AndroidSqliteSecurityStore.create(SupportSqlConnection(db), runner, closer = null, databaseFile = db.path?.let { java.io.File(it) })

    /** Same, with a plain (non-Room) transaction boundary on [db]. */
    @JvmStatic
    @Throws(us.voidpoint.arqs.e2ee.store.StoreException::class)
    public fun create(db: SupportSQLiteDatabase): AndroidSqliteSecurityStore {
        val conn = SupportSqlConnection(db)
        return AndroidSqliteSecurityStore.create(conn, conn.runner, closer = null, databaseFile = db.path?.let { java.io.File(it) })
    }
}

internal class SupportSqlConnection(private val db: SupportSQLiteDatabase) : SqlConnection {
    private fun bind(p: SupportSQLiteProgram, args: Array<out Any?>) {
        args.forEachIndexed { i, a ->
            val idx = i + 1
            when (a) {
                null -> p.bindNull(idx)
                is ByteArray -> p.bindBlob(idx, a)
                is String -> p.bindString(idx, a)
                is Long -> p.bindLong(idx, a)
                is Int -> p.bindLong(idx, a.toLong())
                is Boolean -> p.bindLong(idx, if (a) 1 else 0)
                is Double -> p.bindDouble(idx, a)
                else -> throw IllegalArgumentException("unsupported SQL argument type")
            }
        }
    }

    override fun execute(sql: String, args: Array<out Any?>) {
        if (args.isEmpty()) db.execSQL(sql) else db.execSQL(sql, normalizeArgs(args))
    }

    override fun update(sql: String, args: Array<out Any?>): Int =
        db.compileStatement(sql).use { st -> bind(st, args); st.executeUpdateDelete() }

    override fun insert(sql: String, args: Array<out Any?>) {
        db.compileStatement(sql).use { st -> bind(st, args); st.executeInsert() }
    }

    override fun query(sql: String, args: Array<out Any?>): Cursor = db.query(sql, normalizeArgs(args))

    override fun inTransaction(): Boolean = db.inTransaction()

    val runner: TransactionRunner = object : TransactionRunner {
        override fun <T> runInTransaction(body: Callable<T>): T {
            db.beginTransaction()
            try {
                val r = body.call()
                db.setTransactionSuccessful()
                return r
            } finally {
                db.endTransaction()
            }
        }
    }
}
