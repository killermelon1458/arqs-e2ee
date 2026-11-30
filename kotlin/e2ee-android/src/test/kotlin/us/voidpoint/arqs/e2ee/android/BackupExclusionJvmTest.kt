package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.util.Xml
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.xmlpull.v1.XmlPullParser
import us.voidpoint.arqs.e2ee.android.BackupExclusion.RulePath
import us.voidpoint.arqs.e2ee.android.BackupExclusion.Section
import java.io.File
import java.io.StringReader

@RunWith(RobolectricTestRunner::class)
class BackupExclusionJvmTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()

    private fun parser(xml: String): XmlPullParser = Xml.newPullParser().also { it.setInput(StringReader(xml)) }

    private val standalone = listOf("", "-journal", "-wal", "-shm").map { RulePath("root", "no_backup/arqs-e2ee/security.db$it") }

    @Test fun shippedResourcesExcludeStandaloneStoreEverywhere() {
        val modern = ctx.resources.getXml(R.xml.arqs_e2ee_data_extraction_rules).let { BackupExclusion.parseDataExtractionRules(it) }
        val legacy = ctx.resources.getXml(R.xml.arqs_e2ee_full_backup_content).let { BackupExclusion.parseFullBackupContent(it) }
        assertEquals(setOf(Section.CLOUD_BACKUP, Section.DEVICE_TRANSFER), modern.keys)
        for (p in standalone) {
            assertTrue(modern.getValue(Section.CLOUD_BACKUP).excludes(p))
            assertTrue(modern.getValue(Section.DEVICE_TRANSFER).excludes(p))
            assertTrue(legacy.excludes(p))
        }
        val r = BackupExclusion.evaluate(true, 36, 36, standalone, modern, legacy)
        assertTrue(r.issues.toString(), r.isExcluded)
    }

    @Test fun deviceTransferNeedsExplicitRuleEvenWithAllowBackupFalse() {
        val r = BackupExclusion.evaluate(false, 36, 36, standalone, null, null)
        assertFalse(r.isExcluded)
        assertTrue(r.issues.all { it.contains("device-to-device") })
        // targetSdk < 31: legacy semantics only; allowBackup=false or no_backup suffices
        assertTrue(BackupExclusion.evaluate(false, 30, 36, standalone, null, null).isExcluded)
        assertTrue(BackupExclusion.evaluate(true, 30, 26, standalone, null, null).isExcluded) // no_backup dir
    }

    @Test fun sharedDatabaseModeRequiresDatabaseExclusion() {
        val db = listOf("", "-journal", "-wal", "-shm").map { RulePath("database", "app.db$it") }
        val shipped = ctx.resources.getXml(R.xml.arqs_e2ee_data_extraction_rules).let { BackupExclusion.parseDataExtractionRules(it) }
        assertFalse(BackupExclusion.evaluate(true, 36, 36, db, shipped, null).isExcluded)
        // Pumping Tracker style: every domain excluded in both sections, allowBackup=false
        val all = """<data-extraction-rules>
            <cloud-backup><exclude domain="root" path="."/><exclude domain="file" path="."/><exclude domain="database" path="."/><exclude domain="sharedpref" path="."/><exclude domain="external" path="."/></cloud-backup>
            <device-transfer><exclude domain="root" path="."/><exclude domain="file" path="."/><exclude domain="database" path="."/><exclude domain="sharedpref" path="."/><exclude domain="external" path="."/></device-transfer>
            </data-extraction-rules>"""
        val m = BackupExclusion.parseDataExtractionRules(parser(all))
        assertTrue(BackupExclusion.evaluate(false, 36, 36, db, m, null).isExcluded)
        assertTrue(BackupExclusion.evaluate(false, 36, 26, db + standalone, m, null).isExcluded)
        // ...but with allowBackup=true and no legacy rules, Android 11 and lower would back it up
        assertFalse(BackupExclusion.evaluate(true, 36, 26, db, m, null).isExcluded)
        // explicit db exclusion covers journal/WAL siblings
        val one = BackupExclusion.parseDataExtractionRules(parser("""<data-extraction-rules><cloud-backup><exclude domain="database" path="app.db"/></cloud-backup><device-transfer><exclude domain="database" path="app.db"/></device-transfer></data-extraction-rules>"""))
        val legacy = BackupExclusion.parseFullBackupContent(parser("""<full-backup-content><exclude domain="database" path="app.db"/></full-backup-content>"""))
        assertTrue(BackupExclusion.evaluate(true, 36, 36, db, one, legacy).isExcluded)
    }

    @Test fun includeOnlyRulesExcludeEverythingElse() {
        val m = BackupExclusion.parseDataExtractionRules(parser("""<data-extraction-rules><cloud-backup><include domain="file" path="user-docs"/></cloud-backup><device-transfer><include domain="file" path="user-docs/"/></device-transfer></data-extraction-rules>"""))
        assertTrue(m.getValue(Section.CLOUD_BACKUP).excludes(RulePath("root", "no_backup/arqs-e2ee/security.db")))
        assertFalse(m.getValue(Section.DEVICE_TRANSFER).excludes(RulePath("file", "user-docs/a.txt")))
        assertFalse(BackupExclusion.covers(RulePath("file", "user"), RulePath("file", "user-docs/a")))
    }

    @Test fun runtimeCheckWithStore() {
        val store = AndroidSqliteSecurityStore.openStandalone(ctx, "backupcheck")
        try {
            val paths = BackupExclusion.protectedPaths(ctx, store)
            assertEquals(RulePath("root", "no_backup/arqs-e2ee/backupcheck.db"), paths[0])
            val ok = BackupExclusion.check(ctx, store, R.xml.arqs_e2ee_data_extraction_rules, R.xml.arqs_e2ee_full_backup_content)
            assertTrue(ok.issues.toString(), ok.isExcluded)
            val missing = BackupExclusion.check(ctx, store, 0, 0)
            assertEquals(missing.targetSdk >= 31, !missing.isExcluded)
            assertEquals(RulePath("database", "x.db"), BackupExclusion.toRulePath(ctx, ctx.getDatabasePath("x.db")))
            assertEquals(RulePath("file", "a/b"), BackupExclusion.toRulePath(ctx, File(ctx.filesDir, "a/b")))
        } finally { store.close() }
    }
}
