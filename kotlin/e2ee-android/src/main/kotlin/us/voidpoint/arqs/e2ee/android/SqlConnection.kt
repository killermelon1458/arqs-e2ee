package us.voidpoint.arqs.e2ee.android

import android.database.Cursor
import android.database.sqlite.SQLiteCursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteProgram
import java.util.concurrent.Callable

/**
 * The small SQL surface used by [AndroidSqliteSecurityStore]. Implementations exist for the
 * framework `android.database.sqlite.SQLiteDatabase` and for `androidx.sqlite`
 * `SupportSQLiteDatabase` (e.g. a Room database's `openHelper.writableDatabase`).
 *
 * Inside an [us.voidpoint.arqs.e2ee.AcceptanceHandler] an application may use
 * [SqliteStoreTransaction.sql] to write its own tables (e.g. a durable inbox) in the SAME
 * transaction as the replay record. Arguments may be `null`, [ByteArray], [String], [Long], [Int],
 * [Double] or [Boolean] (stored as 0/1).
 */
public interface SqlConnection {
    /** Executes a statement that returns no rows (DDL, INSERT/UPDATE/DELETE without a count). */
    public fun execute(sql: String, args: Array<out Any?>)

    /** Executes UPDATE/DELETE and returns the number of changed rows. */
    public fun update(sql: String, args: Array<out Any?>): Int

    /** Executes an INSERT; constraint violations throw `android.database.sqlite.SQLiteConstraintException`. */
    public fun insert(sql: String, args: Array<out Any?>)

    /** Runs a query. The caller closes the cursor. */
    public fun query(sql: String, args: Array<out Any?>): Cursor

    /** True if the calling thread currently holds a transaction on this connection. */
    public fun inTransaction(): Boolean
}

/**
 * Runs a block as ONE database transaction on the connection used by the store, committing if it
 * returns and rolling back if it throws (the exception must propagate unchanged).
 *
 * This is how the application supplies the transaction boundary: with Room, pass
 * `roomDatabase.runInTransaction(body)` so that DAO writes made inside an
 * [us.voidpoint.arqs.e2ee.AcceptanceHandler] commit or roll back together with the replay record.
 */
public interface TransactionRunner {
    @Throws(Exception::class)
    public fun <T> runInTransaction(body: Callable<T>): T
}

internal fun bindArg(p: SQLiteProgram, index: Int, a: Any?) {
    when (a) {
        null -> p.bindNull(index)
        is ByteArray -> p.bindBlob(index, a)
        is String -> p.bindString(index, a)
        is Long -> p.bindLong(index, a)
        is Int -> p.bindLong(index, a.toLong())
        is Boolean -> p.bindLong(index, if (a) 1 else 0)
        is Double -> p.bindDouble(index, a)
        else -> throw IllegalArgumentException("unsupported SQL argument type")
    }
}

internal fun normalizeArgs(args: Array<out Any?>): Array<Any?> =
    Array(args.size) { i -> args[i].let { if (it is Boolean) (if (it) 1L else 0L) else if (it is Int) it.toLong() else it } }

/** Framework SQLite implementation. */
internal class FrameworkSqlConnection(private val db: SQLiteDatabase) : SqlConnection {
    override fun execute(sql: String, args: Array<out Any?>) {
        if (args.isEmpty()) db.execSQL(sql) else db.execSQL(sql, normalizeArgs(args))
    }

    override fun update(sql: String, args: Array<out Any?>): Int =
        db.compileStatement(sql).use { st -> args.forEachIndexed { i, a -> bindArg(st, i + 1, a) }; st.executeUpdateDelete() }

    override fun insert(sql: String, args: Array<out Any?>) {
        db.compileStatement(sql).use { st -> args.forEachIndexed { i, a -> bindArg(st, i + 1, a) }; st.executeInsert() }
    }

    override fun query(sql: String, args: Array<out Any?>): Cursor =
        db.rawQueryWithFactory({ _, driver, editTable, q ->
            args.forEachIndexed { i, a -> bindArg(q, i + 1, a) }
            SQLiteCursor(driver, editTable, q)
        }, sql, null, "")

    override fun inTransaction(): Boolean = db.inTransaction()

    /** Default boundary: an EXCLUSIVE framework transaction (serializes writers). */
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
