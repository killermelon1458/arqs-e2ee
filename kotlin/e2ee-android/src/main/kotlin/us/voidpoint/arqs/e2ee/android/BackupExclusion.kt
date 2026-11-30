package us.voidpoint.arqs.e2ee.android

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import org.xmlpull.v1.XmlPullParser
import java.io.File

/**
 * Runtime verification that ARQS E2EE security state is excluded from Android backup/restore and
 * device-to-device transfer (PROTOCOL_V1.md §11.2, IMPLEMENTATION_PLAN.md "Android adapter").
 *
 * The library cannot read the app's manifest backup attributes portably, so the application passes
 * the resource IDs it declared (`android:dataExtractionRules`, `android:fullBackupContent`; 0 if
 * none). The check is static and conservative: it reports an issue unless every relevant
 * configuration provably excludes every security-state file:
 *  - Android 12+ / targetSdk >= 31 cloud backup: `allowBackup=false`, the platform `no_backup/`
 *    exclusion, or a `<cloud-backup>` rule.
 *  - Android 12+ / targetSdk >= 31 device-to-device transfer: a `<device-transfer>` rule is REQUIRED
 *    (`allowBackup=false` does not disable it, and the check does not rely on `no_backup/` for it).
 *  - Android 11 and lower (or targetSdk < 31), cloud and D2D: `allowBackup=false`, `no_backup/`,
 *    or a `full-backup-content` rule.
 * All configurations are checked regardless of the current device so that a passing result holds on
 * every supported release (minSdk 26).
 *
 * Rule paths are interpreted exactly as the platform does (`FullBackup.BackupScheme`, API 26 and
 * 31 bytecode, AR-08): no trimming; a path containing `..` or `//` is skipped by the platform and
 * therefore excludes nothing; `.` segments and a trailing `/` are canonicalized away; a `database`
 * file rule also covers its `-journal` and `-wal` siblings but NOT `-shm`.
 *
 * [check] additionally (AR-08) compares the resource IDs it is given with the manifest's
 * `ApplicationInfo.dataExtractionRulesRes` and `fullBackupContent` on API 31+ when those hidden
 * fields are readable (below API 31 the platform does not pass `fullBackupContent` to the app
 * process; a [Report.notes] entry says when a cross-check was not possible), and reports a custom
 * `android:backupAgent` as unverifiable.
 */
public object BackupExclusion {

    /** A file as backup rules address it: domain (`root`, `file`, `database`, `sharedpref`, ...) and relative path. */
    public class RulePath(public val domain: String, public val path: String) {
        override fun toString(): String = "$domain:$path"
        override fun equals(other: Any?): Boolean = other is RulePath && other.domain == domain && other.path == path
        override fun hashCode(): Int = domain.hashCode() * 31 + path.hashCode()
    }

    public enum class Section { CLOUD_BACKUP, DEVICE_TRANSFER, LEGACY_FULL_BACKUP }

    /** Parsed include/exclude rules of one section. */
    public class SectionRules(public val includes: List<RulePath>, public val excludes: List<RulePath>) {
        /** True if [p] is NOT backed up/transferred under these rules alone. */
        public fun excludes(p: RulePath): Boolean =
            excludes.any { covers(it, p) } || (includes.isNotEmpty() && includes.none { covers(it, p) })
    }

    public class Report internal constructor(
        public val allowBackup: Boolean,
        public val targetSdk: Int,
        public val deviceSdk: Int,
        public val protectedPaths: List<RulePath>,
        public val issues: List<String>,
        /** Non-blocking remarks, e.g. that the manifest's rule resource IDs could not be read to cross-check. */
        public val notes: List<String> = emptyList(),
    ) {
        /** True if no configuration can back up or transfer security state. */
        public val isExcluded: Boolean get() = issues.isEmpty()
        override fun toString(): String = "BackupExclusion.Report(excluded=$isExcluded, issues=$issues, notes=$notes)"
    }

    /**
     * Files that make up a store's state (database plus `-journal`, `-wal` and `-shm` siblings) as
     * rule paths. A `database` rule for the file covers `-journal`/`-wal` only; `-shm` needs its own
     * rule (or a directory/domain rule).
     */
    @JvmStatic
    public fun protectedPaths(context: Context, store: AndroidSqliteSecurityStore): List<RulePath> {
        val f = store.databaseFile ?: throw IllegalArgumentException("store has no database file")
        return listOf("", "-journal", "-wal", "-shm").map { toRulePath(context, File(f.path + it)) }
    }

    /**
     * Checks that [store]'s files are excluded. [dataExtractionRulesRes] / [fullBackupContentRes]
     * are the XML resources the app's manifest references (0 = attribute absent).
     */
    @JvmStatic
    public fun check(context: Context, store: AndroidSqliteSecurityStore, dataExtractionRulesRes: Int, fullBackupContentRes: Int): Report =
        check(context, protectedPaths(context, store), dataExtractionRulesRes, fullBackupContentRes)

    @JvmStatic
    public fun check(context: Context, paths: List<RulePath>, dataExtractionRulesRes: Int, fullBackupContentRes: Int): Report {
        val ai = context.applicationInfo
        val allowBackup = (ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        val res = context.resources
        val modern = if (dataExtractionRulesRes == 0) null else res.getXml(dataExtractionRulesRes).let { x ->
            try { parseDataExtractionRules(x) } finally { x.close() }
        }
        val legacy = if (fullBackupContentRes == 0) null else res.getXml(fullBackupContentRes).let { x ->
            try { parseFullBackupContent(x) } finally { x.close() }
        }
        val base = evaluate(allowBackup, ai.targetSdkVersion, Build.VERSION.SDK_INT, paths, modern, legacy)
        val m = manifestFindings(Build.VERSION.SDK_INT, allowBackup, ai.targetSdkVersion, ai.backupAgentName,
            hiddenIntField(ai, "dataExtractionRulesRes"), hiddenIntField(ai, "fullBackupContent"),
            dataExtractionRulesRes, fullBackupContentRes)
        return Report(allowBackup, base.targetSdk, base.deviceSdk, paths, (base.issues + m.first).distinct(), m.second)
    }

    /** Reads a hidden `ApplicationInfo` int field, or null if absent or blocked by hidden-API policy. */
    private fun hiddenIntField(ai: ApplicationInfo, name: String): Int? = try {
        ApplicationInfo::class.java.getField(name).getInt(ai)
    } catch (_: Throwable) { null }

    /**
     * Manifest consistency (AR-08 b, c): the rule resources passed to [check] must be the ones the
     * manifest declares, and a custom backup agent makes the result unverifiable. Returns (issues, notes).
     */
    internal fun manifestFindings(
        deviceSdk: Int, allowBackup: Boolean, targetSdk: Int, backupAgentName: String?,
        declaredDataExtraction: Int?, declaredFullBackup: Int?, givenDataExtraction: Int, givenFullBackup: Int,
    ): Pair<List<String>, List<String>> {
        val issues = ArrayList<String>(); val notes = ArrayList<String>()
        if (backupAgentName != null && (allowBackup || targetSdk >= 31)) {
            issues += "custom backup agent ($backupAgentName): what it backs up or transfers cannot be verified"
        }
        if (deviceSdk >= 31) {
            when {
                declaredDataExtraction == null -> notes += "manifest dataExtractionRules not readable; the passed resource ID is trusted"
                declaredDataExtraction != givenDataExtraction -> issues +=
                    "manifest dataExtractionRules (0x${Integer.toHexString(declaredDataExtraction)}) differs from the checked resource (0x${Integer.toHexString(givenDataExtraction)})"
            }
        }
        when {
            // Below API 31 ApplicationInfo does not parcel fullBackupContent to the app process
            // (API 26 bytecode: always 0 there), so it cannot be cross-checked.
            deviceSdk < 31 -> notes += "manifest fullBackupContent not visible to apps below API 31; the passed resource ID is trusted"
            declaredFullBackup == null -> notes += "manifest fullBackupContent not readable; the passed resource ID is trusted"
            // Negative: android:fullBackupContent="false" (no full-data backup); 0: attribute absent.
            declaredFullBackup < 0 -> Unit
            declaredFullBackup != givenFullBackup -> issues +=
                "manifest fullBackupContent (0x${Integer.toHexString(declaredFullBackup)}) differs from the checked resource (0x${Integer.toHexString(givenFullBackup)})"
        }
        return issues to notes
    }

    internal fun evaluate(
        allowBackup: Boolean, targetSdk: Int, deviceSdk: Int, paths: List<RulePath>,
        modern: Map<Section, SectionRules>?, legacy: SectionRules?,
    ): Report {
        val issues = ArrayList<String>()
        for (p in paths) {
            val noBackupDir = p.domain == "root" && (p.path == "no_backup" || p.path.startsWith("no_backup/"))
            // Android 12+ with targetSdk >= 31: dataExtractionRules govern.
            if (targetSdk >= 31) {
                val cloud = modern?.get(Section.CLOUD_BACKUP)
                if (allowBackup && !noBackupDir && (cloud == null || !cloud.excludes(p))) {
                    issues += "cloud backup (Android 12+) may include $p"
                }
                val d2d = modern?.get(Section.DEVICE_TRANSFER)
                if (d2d == null || !d2d.excludes(p)) {
                    issues += "device-to-device transfer (Android 12+) may include $p; add a <device-transfer> exclude"
                }
            }
            // Android 11 and lower, or targetSdk < 31 on any release: fullBackupContent governs both.
            if (allowBackup && !noBackupDir && (legacy == null || !legacy.excludes(p))) {
                issues += "backup/transfer on Android 11 and lower (or targetSdk < 31) may include $p"
            }
        }
        return Report(allowBackup, targetSdk, deviceSdk, paths, issues.distinct())
    }

    // ---------------------------------------------------------------- parsing (XmlPullParser)

    @JvmStatic
    public fun parseDataExtractionRules(p: XmlPullParser): Map<Section, SectionRules> {
        val out = HashMap<Section, SectionRules>()
        var section: Section? = null
        var inc = ArrayList<RulePath>(); var exc = ArrayList<RulePath>()
        while (true) {
            when (p.next()) {
                XmlPullParser.END_DOCUMENT -> return out
                XmlPullParser.START_TAG -> when (p.name) {
                    "cloud-backup" -> { section = Section.CLOUD_BACKUP; inc = ArrayList(); exc = ArrayList() }
                    "device-transfer" -> { section = Section.DEVICE_TRANSFER; inc = ArrayList(); exc = ArrayList() }
                    "include" -> if (section != null) inc += rule(p)
                    "exclude" -> if (section != null) exc += rule(p)
                }
                XmlPullParser.END_TAG -> if ((p.name == "cloud-backup" || p.name == "device-transfer") && section != null) {
                    out[section] = SectionRules(inc, exc); section = null
                }
            }
        }
    }

    @JvmStatic
    public fun parseFullBackupContent(p: XmlPullParser): SectionRules {
        val inc = ArrayList<RulePath>(); val exc = ArrayList<RulePath>()
        while (true) {
            when (p.next()) {
                XmlPullParser.END_DOCUMENT -> return SectionRules(inc, exc)
                XmlPullParser.START_TAG -> when (p.name) {
                    "include" -> inc += rule(p)
                    "exclude" -> exc += rule(p)
                }
            }
        }
    }

    private fun rule(p: XmlPullParser): RulePath {
        var domain = ""; var path = ""
        for (i in 0 until p.attributeCount) {
            when (p.getAttributeName(i)) {
                "domain" -> domain = p.getAttributeValue(i)
                "path" -> path = p.getAttributeValue(i)
            }
        }
        return RulePath(domain, path)
    }

    /**
     * The platform's reading of a rule path relative to its domain directory (FullBackup
     * `extractCanonicalFile`: null path = "", `..` or `//` anywhere = rule skipped, then
     * `new File(domainDir, path).getCanonicalFile()`). Returns null if the platform skips the rule.
     * No trimming: a padded path names a different (non-existent) file on the device (AR-08 a).
     */
    internal fun canonicalRulePath(path: String): String? {
        if (path.contains("..") || path.contains("//")) return null
        return path.split('/').filter { it.isNotEmpty() && it != "." }.joinToString("/")
    }

    /**
     * Whether [rule] covers [p]. A `database` file rule also covers its `-journal` and `-wal`
     * siblings (the platform adds exactly these two); never `-shm` (AR-08 d).
     */
    internal fun covers(rule: RulePath, p: RulePath): Boolean {
        if (rule.domain != p.domain) return false
        val r = canonicalRulePath(rule.path) ?: return false
        if (r.isEmpty()) return true
        if (p.path == r || p.path.startsWith("$r/")) return true
        if (p.domain == "database") return listOf("-journal", "-wal").any { p.path == r + it }
        return false
    }

    /** Maps an absolute app-private file to its backup-rule domain and relative path. */
    @JvmStatic
    public fun toRulePath(context: Context, file: File): RulePath {
        val c = context.applicationContext
        val f = file.canonicalFile
        val dataDir = File(c.applicationInfo.dataDir).canonicalFile
        val dbDir = c.getDatabasePath("x").parentFile!!.canonicalFile
        val candidates = listOf(
            "database" to dbDir,
            "file" to c.filesDir.canonicalFile,
            "sharedpref" to File(dataDir, "shared_prefs").canonicalFile,
            "root" to dataDir,
        )
        for ((domain, dir) in candidates) {
            val rel = relative(dir, f) ?: continue
            return RulePath(domain, rel)
        }
        return RulePath("external-or-unknown", f.path)
    }

    private fun relative(dir: File, f: File): String? {
        val d = dir.path.trimEnd('/') + "/"
        return if (f.path.startsWith(d)) f.path.substring(d.length) else null
    }
}
