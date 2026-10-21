package the.jomoad.adblocker.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Blocked-request counts per day, so old days can be dropped and the stats stay small.
 * [app] is "" when Android couldn't say which app asked.
 */
internal class StatsDb(context: Context) : SQLiteOpenHelper(context, "stats.db", null, 1) {

    class Row(val day: Long, val domain: String, val app: String, val count: Long)

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE blocked (day INTEGER NOT NULL, domain TEXT NOT NULL, app TEXT NOT NULL, " +
                    "count INTEGER NOT NULL, PRIMARY KEY (day, domain, app)) WITHOUT ROWID"
        )
        db.execSQL(
            "CREATE TABLE list_blocked (day INTEGER NOT NULL, list TEXT NOT NULL, " +
                    "count INTEGER NOT NULL, PRIMARY KEY (day, list)) WITHOUT ROWID"
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {}

    /** Adds to the counts in one transaction. [lists] maps (day, list ID) to the number to add. */
    fun add(rows: List<Row>, lists: Map<Pair<Long, String>, Long>) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            // No UPSERT before Android 11's SQLite: update, and insert if there was no row
            val update = db.compileStatement("UPDATE blocked SET count = count + ? WHERE day = ? AND domain = ? AND app = ?")
            val insert = db.compileStatement("INSERT INTO blocked (day, domain, app, count) VALUES (?, ?, ?, ?)")
            for (r in rows) {
                update.bindLong(1, r.count)
                update.bindLong(2, r.day)
                update.bindString(3, r.domain)
                update.bindString(4, r.app)
                if (update.executeUpdateDelete() == 0) {
                    insert.bindLong(1, r.day)
                    insert.bindString(2, r.domain)
                    insert.bindString(3, r.app)
                    insert.bindLong(4, r.count)
                    insert.executeInsert()
                }
            }
            val updateList = db.compileStatement("UPDATE list_blocked SET count = count + ? WHERE day = ? AND list = ?")
            val insertList = db.compileStatement("INSERT INTO list_blocked (day, list, count) VALUES (?, ?, ?)")
            for ((key, count) in lists) {
                updateList.bindLong(1, count)
                updateList.bindLong(2, key.first)
                updateList.bindString(3, key.second)
                if (updateList.executeUpdateDelete() == 0) {
                    insertList.bindLong(1, key.first)
                    insertList.bindString(2, key.second)
                    insertList.bindLong(3, count)
                    insertList.executeInsert()
                }
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /** Counts per domain and app, summed over the days kept. */
    fun domainTotals(): List<Row> {
        val out = ArrayList<Row>()
        readableDatabase.rawQuery("SELECT domain, app, SUM(count) FROM blocked GROUP BY domain, app", null).use { c ->
            while (c.moveToNext()) out.add(Row(0, c.getString(0), c.getString(1), c.getLong(2)))
        }
        return out
    }

    fun listTotals(): Map<String, Long> {
        val out = HashMap<String, Long>()
        readableDatabase.rawQuery("SELECT list, SUM(count) FROM list_blocked GROUP BY list", null).use { c ->
            while (c.moveToNext()) out[c.getString(0)] = c.getLong(1)
        }
        return out
    }

    /** Drops days before [firstDay]. */
    fun prune(firstDay: Long) {
        val db = writableDatabase
        db.delete("blocked", "day < ?", arrayOf(firstDay.toString()))
        db.delete("list_blocked", "day < ?", arrayOf(firstDay.toString()))
    }

    fun deleteDomain(domain: String) {
        writableDatabase.delete("blocked", "domain = ?", arrayOf(domain))
    }

    fun clear() {
        val db = writableDatabase
        db.delete("blocked", null, null)
        db.delete("list_blocked", null, null)
    }
}
