package us.voidpoint.arqs.e2ee.testing

import us.voidpoint.arqs.e2ee.store.ReplayConflictException
import us.voidpoint.arqs.e2ee.store.SecurityStore
import us.voidpoint.arqs.e2ee.store.StoreException
import us.voidpoint.arqs.e2ee.store.TransactionBody
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * TEST-ONLY, INSECURE persistent store used by the interop CLI. A directory holding a
 * `TEST-ONLY-INSECURE` marker, `state.bin` and a `lock` file. Each transaction takes an exclusive
 * file lock (cross-process) and an in-process lock, reads the state, runs the body and commits by
 * writing a temp file, fsync and atomic rename. Private keys are stored unprotected if used with
 * [InsecureTestKeyProtector] — that is the point of the marker.
 */
public class FileSecurityStore private constructor(private val dir: Path) : SecurityStore {
    private val lock = ReentrantLock()
    private val stateFile = dir.resolve(STATE)

    override fun <T> inTransaction(body: TransactionBody<T>): T = lock.withLock {
        try {
            FileChannel.open(dir.resolve(LOCK), StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { ch ->
                ch.lock().use {
                    val state = try { StateCodec.decode(Files.readAllBytes(stateFile)) } catch (e: IOException) {
                        throw StoreException(StoreException.Kind.CORRUPT, "test store unreadable", e)
                    }
                    val tx = LoggingTransaction(state.copy())
                    val result = body.run(tx)
                    if (tx.log.isNotEmpty()) {
                        for (k in tx.insertedReplayKeys) if (state.replays.containsKey(k)) throw ReplayConflictException()
                        for (f in tx.log) f(state)
                        state.checkConstraints()
                        writeAtomically(StateCodec.encode(state))
                    }
                    result
                }
            }
        } catch (e: IOException) {
            throw StoreException(StoreException.Kind.UNAVAILABLE, "test store I/O failure", e)
        }
    }

    private fun writeAtomically(bytes: ByteArray) {
        val tmp = dir.resolve("$STATE.tmp")
        RandomAccessFile(tmp.toFile(), "rw").use { f -> f.setLength(0); f.write(bytes); f.fd.sync() }
        Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        try { FileChannel.open(dir, StandardOpenOption.READ).use { it.force(true) } } catch (e: IOException) { /* best effort on some FS */ }
    }

    public companion object {
        public const val MARKER: String = "TEST-ONLY-INSECURE"
        private const val STATE = "state.bin"
        private const val LOCK = "lock"

        /** Creates a new empty store; fails if [dir] already contains one. */
        @JvmStatic
        public fun create(dir: Path): FileSecurityStore {
            if (Files.exists(dir.resolve(STATE)) || Files.exists(dir.resolve(MARKER))) throw IOException("store already exists")
            Files.createDirectories(dir)
            Files.write(dir.resolve(MARKER), ("This directory is a TEST-ONLY E2EE store. Private keys are NOT protected.\n").toByteArray())
            val s = FileSecurityStore(dir)
            s.writeAtomically(StateCodec.encode(StoreState()))
            return s
        }

        /** Opens an existing store; never creates one. */
        @JvmStatic
        public fun open(dir: Path): FileSecurityStore {
            if (!Files.isRegularFile(dir.resolve(MARKER)) || !Files.isRegularFile(dir.resolve(STATE))) throw IOException("no test store at path")
            return FileSecurityStore(dir)
        }

        @JvmStatic
        public fun exists(dir: Path): Boolean = Files.exists(dir.resolve(STATE)) || Files.exists(dir.resolve(MARKER))
    }
}
