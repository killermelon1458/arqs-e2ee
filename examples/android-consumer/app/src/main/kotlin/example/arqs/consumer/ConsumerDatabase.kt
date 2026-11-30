package example.arqs.consumer

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase

/** Application inbox row written in the SAME transaction as the E2EE replay record. */
@Entity(tableName = "inbox")
class InboxMessage(@PrimaryKey val messageIdHex: String, val relationshipIdHex: String, val payload: ByteArray)

@Dao
interface InboxDao {
    @Insert fun insert(m: InboxMessage)
    @Query("SELECT COUNT(*) FROM inbox") fun count(): Int
}

/** The app's own Room database; the adapter adds its arqs_e2ee_* tables next to the entities. */
@Database(entities = [InboxMessage::class], version = 1, exportSchema = false)
abstract class ConsumerDatabase : RoomDatabase() {
    abstract fun inbox(): InboxDao

    companion object {
        const val NAME = "consumer.db"
        fun open(context: Context, name: String = NAME): ConsumerDatabase =
            Room.databaseBuilder(context.applicationContext, ConsumerDatabase::class.java, name).build()
    }
}
