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
    // Hidden ApplicationInfo fields (present in the Robolectric framework jar), set reflectively.
    private var android.content.pm.ApplicationInfo.dataExtractionRulesResCompat: Int
        get() = javaClass.getField("dataExtractionRulesRes").getInt(this)
        set(v) { javaClass.getField("dataExtractionRulesRes").setInt(this, v) }
    private var android.content.pm.ApplicationInfo.fullBackupContentCompat: Int
        get() = javaClass.getField("fullBackupContent").getInt(this)
        set(v) { javaClass.getField("fullBackupContent").setInt(this, v) }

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
        // explicit db exclusion covers journal/WAL siblings, but NOT -shm (platform adds -journal/-wal only, AR-08 d)
        val one = BackupExclusion.parseDataExtractionRules(parser("""<data-extraction-rules><cloud-backup><exclude domain="database" path="app.db"/></cloud-backup><device-transfer><exclude domain="database" path="app.db"/></device-transfer></data-extraction-rules>"""))
        val legacy = BackupExclusion.parseFullBackupContent(parser("""<full-backup-content><exclude domain="database" path="app.db"/></full-backup-content>"""))
        val noShm = BackupExclusion.evaluate(true, 36, 36, db, one, legacy)
        assertFalse(noShm.isExcluded)
        assertTrue(noShm.issues.toString(), noShm.issues.all { it.contains("database:app.db-shm") })
        val oneShm = BackupExclusion.parseDataExtractionRules(parser("""<data-extraction-rules><cloud-backup><exclude domain="database" path="app.db"/><exclude domain="database" path="app.db-shm"/></cloud-backup><device-transfer><exclude domain="database" path="app.db"/><exclude domain="database" path="app.db-shm"/></device-transfer></data-extraction-rules>"""))
        val legacyShm = BackupExclusion.parseFullBackupContent(parser("""<full-backup-content><exclude domain="database" path="app.db"/><exclude domain="database" path="app.db-shm"/></full-backup-content>"""))
        assertTrue(BackupExclusion.evaluate(true, 36, 36, db, oneShm, legacyShm).isExcluded)
    }

    @Test fun includeOnlyRulesExcludeEverythingElse() {
        val m = BackupExclusion.parseDataExtractionRules(parser("""<data-extraction-rules><cloud-backup><include domain="file" path="user-docs"/></cloud-backup><device-transfer><include domain="file" path="user-docs/"/></device-transfer></data-extraction-rules>"""))
        assertTrue(m.getValue(Section.CLOUD_BACKUP).excludes(RulePath("root", "no_backup/arqs-e2ee/security.db")))
        assertFalse(m.getValue(Section.DEVICE_TRANSFER).excludes(RulePath("file", "user-docs/a.txt")))
        assertFalse(BackupExclusion.covers(RulePath("file", "user"), RulePath("file", "user-docs/a")))
    }

    @Test fun runtimeCheckWithStore() {
        val store = AndroidSqliteSecurityStore.openStandalone(ctx, "backupcheck")
        val ai = ctx.applicationInfo
        val savedDe = ai.dataExtractionRulesResCompat; val savedFb = ai.fullBackupContentCompat
        try {
            val paths = BackupExclusion.protectedPaths(ctx, store)
            assertEquals(RulePath("root", "no_backup/arqs-e2ee/backupcheck.db"), paths[0])
            // the manifest must declare the resources that are checked (AR-08 b)
            ai.dataExtractionRulesResCompat = R.xml.arqs_e2ee_data_extraction_rules
            ai.fullBackupContentCompat = R.xml.arqs_e2ee_full_backup_content
            val ok = BackupExclusion.check(ctx, store, R.xml.arqs_e2ee_data_extraction_rules, R.xml.arqs_e2ee_full_backup_content)
            assertTrue(ok.issues.toString(), ok.isExcluded)
            assertTrue(ok.notes.toString(), ok.notes.isEmpty())
            ai.dataExtractionRulesResCompat = 0; ai.fullBackupContentCompat = 0
            val missing = BackupExclusion.check(ctx, store, 0, 0)
            assertEquals(missing.targetSdk >= 31, !missing.isExcluded)
            assertEquals(RulePath("database", "x.db"), BackupExclusion.toRulePath(ctx, ctx.getDatabasePath("x.db")))
            assertEquals(RulePath("file", "a/b"), BackupExclusion.toRulePath(ctx, File(ctx.filesDir, "a/b")))
        } finally { ai.dataExtractionRulesResCompat = savedDe; ai.fullBackupContentCompat = savedFb; store.close() }
    }

    /** AR-08 b: the checked resources must be the manifest's; a mismatch is an issue. */
    @Test fun checkedResourcesMustMatchManifest() {
        val store = AndroidSqliteSecurityStore.openStandalone(ctx, "backupcheck2")
        val ai = ctx.applicationInfo
        val savedDe = ai.dataExtractionRulesResCompat; val savedFb = ai.fullBackupContentCompat
        try {
            ai.dataExtractionRulesResCompat = 0 // manifest declares no rules, app passes the shipped ones
            ai.fullBackupContentCompat = R.xml.arqs_e2ee_full_backup_content
            val r = BackupExclusion.check(ctx, store, R.xml.arqs_e2ee_data_extraction_rules, R.xml.arqs_e2ee_full_backup_content)
            assertFalse(r.isExcluded)
            assertTrue(r.issues.toString(), r.issues.any { it.contains("dataExtractionRules") })
            // pure logic, including unreadable hidden fields (-> note, not issue) and fullBackupContent="false"
            val (i1, n1) = BackupExclusion.manifestFindings(36, true, 36, null, null, null, 5, 6)
            assertTrue(i1.isEmpty()); assertEquals(2, n1.size)
            val (i2, n2) = BackupExclusion.manifestFindings(30, true, 36, null, 7, 0, 5, 9)
            assertTrue("below API 31 neither field is reliable (fullBackupContent is not parcelled on API 26)", i2.isEmpty())
            assertEquals(1, n2.size)
            assertTrue("fullBackupContent=false is fine", BackupExclusion.manifestFindings(36, true, 36, null, 5, -1, 5, 0).first.isEmpty())
            val (i3, _) = BackupExclusion.manifestFindings(36, true, 36, null, 5, 6, 5, 9)
            assertEquals(1, i3.size)
        } finally { ai.dataExtractionRulesResCompat = savedDe; ai.fullBackupContentCompat = savedFb; store.close() }
    }

    /** AR-08 c: a custom backup agent makes the configuration unverifiable. */
    @Test fun customBackupAgentIsUnverifiable() {
        val (issues, _) = BackupExclusion.manifestFindings(36, true, 36, "com.example.MyAgent", 5, 6, 5, 6)
        assertTrue(issues.toString(), issues.single().contains("custom backup agent"))
        // allowBackup=false and targetSdk < 31: nothing is backed up or transferred
        assertTrue(BackupExclusion.manifestFindings(36, false, 30, "com.example.MyAgent", 5, 6, 5, 6).first.isEmpty())
        // targetSdk >= 31: device-to-device transfer ignores allowBackup=false
        assertEquals(1, BackupExclusion.manifestFindings(36, false, 31, "com.example.MyAgent", 5, 6, 5, 6).first.size)
        val store = AndroidSqliteSecurityStore.openStandalone(ctx, "backupcheck3")
        val ai = ctx.applicationInfo
        val saved = ai.backupAgentName
        try {
            ai.backupAgentName = "com.example.MyAgent"
            assertFalse(BackupExclusion.check(ctx, store, R.xml.arqs_e2ee_data_extraction_rules, R.xml.arqs_e2ee_full_backup_content).isExcluded)
        } finally { ai.backupAgentName = saved; store.close() }
    }

    /** AR-08 a: rule paths are read literally, like FullBackup.BackupScheme (no trim; `..`/`//` skip the rule). */
    @Test fun rulePathsAreCanonicalizedLikeThePlatform() {
        val p = RulePath("root", "no_backup/arqs-e2ee/security.db")
        assertTrue(BackupExclusion.covers(RulePath("root", "no_backup/arqs-e2ee"), p))
        assertTrue(BackupExclusion.covers(RulePath("root", "no_backup/arqs-e2ee/"), p))
        assertTrue(BackupExclusion.covers(RulePath("root", "./no_backup/./arqs-e2ee"), p))
        assertTrue(BackupExclusion.covers(RulePath("root", "/no_backup/arqs-e2ee"), p))
        assertTrue(BackupExclusion.covers(RulePath("root", "."), p))
        assertTrue(BackupExclusion.covers(RulePath("root", ""), p))
        assertFalse(BackupExclusion.covers(RulePath("root", " no_backup/arqs-e2ee"), p))
        assertFalse(BackupExclusion.covers(RulePath("root", "no_backup/arqs-e2ee "), p))
        assertFalse(BackupExclusion.covers(RulePath("root", "no_backup//arqs-e2ee"), p))
        assertFalse(BackupExclusion.covers(RulePath("root", "no_backup/x/../arqs-e2ee"), p))
        assertFalse(BackupExclusion.covers(RulePath("database", "app.db"), RulePath("database", "app.db-shm")))
        assertTrue(BackupExclusion.covers(RulePath("database", "app.db"), RulePath("database", "app.db-wal")))
        assertTrue(BackupExclusion.covers(RulePath("database", "app.db"), RulePath("database", "app.db-journal")))
    }
}
