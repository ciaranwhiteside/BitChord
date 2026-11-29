package com.music.bitchord.auth

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * [KeystorePrefs] and [EncryptedPrefs]' migration, over plain JCE keys in
 * place of the Keystore ones: the cipher code is the same, only the key's
 * provider differs.
 */
class KeystorePrefsTest {

    private val aes = aesKey()
    private val mac = macKey()
    private val file = MemoryPrefs()

    private fun store(aesKey: SecretKey = aes, macKey: SecretKey = mac) = KeystorePrefs(file, "test_ks", aesKey, macKey)

    @Test
    fun `every type round-trips through the file`() {
        store().edit()
            .putString("cookie", "SID=abc; HSID=déf")
            .putStringSet("set", setOf("a", "b", ""))
            .putInt("int", -7)
            .putLong("long", Long.MAX_VALUE)
            .putFloat("float", 1.5f)
            .putBoolean("bool", true)
            .putString("long string", "x".repeat(100_000))
            .commit()

        val reopened = store()
        assertEquals("SID=abc; HSID=déf", reopened.getString("cookie", null))
        assertEquals(setOf("a", "b", ""), reopened.getStringSet("set", null))
        assertEquals(-7, reopened.getInt("int", 0))
        assertEquals(Long.MAX_VALUE, reopened.getLong("long", 0))
        assertEquals(1.5f, reopened.getFloat("float", 0f))
        assertTrue(reopened.getBoolean("bool", false))
        assertEquals(100_000, reopened.getString("long string", null)!!.length)
        assertEquals(setOf("cookie", "set", "int", "long", "float", "bool", "long string"), reopened.all.keys)
    }

    @Test
    fun `neither names nor values are stored readable`() {
        store().edit().putString("cookie", "SID=secret").commit()
        val raw = file.all
        assertEquals(1, raw.size)
        assertFalse(raw.keys.single().contains("cookie"))
        assertFalse((raw.values.single() as String).contains("SID=secret"))
    }

    @Test
    fun `the same value encrypts differently each time`() {
        val prefs = store()
        prefs.edit().putString("k", "v").commit()
        val first = file.all.values.single()
        prefs.edit().putString("k", "v").commit()
        assertTrue(first != file.all.values.single())
    }

    @Test
    fun `defaults, nulls, remove and clear follow the SharedPreferences contract`() {
        val prefs = store()
        assertNull(prefs.getString("missing", null))
        assertEquals(3, prefs.getInt("missing", 3))
        assertFalse(prefs.contains("missing"))

        prefs.edit().putString("a", "1").putString("b", "2").putStringSet("c", setOf("x")).commit()
        prefs.edit().putString("a", null).putStringSet("c", null).commit()
        assertFalse(prefs.contains("a"))
        assertFalse(prefs.contains("c"))
        assertTrue(prefs.contains("b"))

        prefs.edit().remove("b").commit()
        assertTrue(prefs.all.isEmpty())
        assertTrue(file.all.isEmpty())

        prefs.edit().putString("d", "4").putString("e", "5").commit()
        // clear() applies before the same editor's puts, whatever the call order.
        prefs.edit().putString("f", "6").clear().commit()
        assertEquals(mapOf("f" to "6"), prefs.all)
        assertEquals(mapOf("f" to "6"), store().all)
    }

    @Test
    fun `a stored string set is a copy of the caller's`() {
        val prefs = store()
        val mine = mutableSetOf("a")
        prefs.edit().putStringSet("s", mine).apply()
        mine.add("b")
        assertEquals(setOf("a"), prefs.getStringSet("s", null))
    }

    @Test
    fun `a tampered entry is unreadable and dropped, the rest survive`() {
        store().edit().putString("keep", "1").commit()
        val keepSlot = file.all.keys.single()
        store().edit().putString("tamper", "2").commit()
        val tamperedSlot = file.all.keys.single { it != keepSlot }
        val stored = file.all[tamperedSlot] as String
        file.data[tamperedSlot] = stored.substring(0, 20) + (if (stored[20] == 'A') 'B' else 'A') + stored.substring(21)

        val reopened = store()
        assertEquals(mapOf("keep" to "1"), reopened.all)
        assertFalse("dropped from the file too", file.all.containsKey(tamperedSlot))
    }

    @Test
    fun `an entry moved to another name's slot fails authentication`() {
        store().edit().putString("a", "1").putString("b", "2").commit()
        val (first, second) = file.all.keys.toList()
        val firstValue = file.data[first]
        file.data[first] = file.data[second]
        file.data[second] = firstValue
        assertTrue(store().all.isEmpty())
    }

    @Test
    fun `garbage in the file is unreadable rather than fatal`() {
        file.data["junk"] = "not base64 !!"
        file.data["short"] = "AAAA"
        file.data["number"] = 5
        val prefs = store()
        assertTrue(prefs.all.isEmpty())
        assertTrue(file.all.isEmpty())
    }

    @Test
    fun `a lost key leaves a store that starts empty and works`() {
        store().edit().putString("cookie", "old").commit()
        val newAes = aesKey()
        val newMac = macKey()
        val rekeyed = store(newAes, newMac)
        assertTrue(rekeyed.all.isEmpty())
        assertTrue(file.all.isEmpty())
        rekeyed.edit().putString("cookie", "new").commit()
        assertEquals("new", store(newAes, newMac).getString("cookie", null))
    }

    @Test
    fun `a failed commit reports false and leaves the file as it was`() {
        val prefs = store()
        prefs.edit().putString("a", "1").commit()
        file.failCommits = true
        assertFalse(prefs.edit().putString("a", "2").commit())
        file.failCommits = false
        assertEquals("1", store().getString("a", null))
    }

    @Test
    fun `legacy entries are copied, verified, then the legacy file deleted`() {
        val prefs = store()
        prefs.edit().putString("cookie", "stale").commit()
        var deleted = false
        val legacy = mapOf("cookie" to "SID=1", "n" to 2L, "set" to setOf("x"), "on" to true)
        EncryptedPrefs.migrateLegacy({ legacy }, prefs, "test", { deleted = true })
        assertTrue(deleted)
        assertEquals(legacy, store().all)
    }

    @Test
    fun `a legacy keyset that fails verification is deleted, never fatal`() {
        var deleted = false
        EncryptedPrefs.migrateLegacy({ throw SecurityException("keyset", AEADBadTagException()) }, store(), "test", { deleted = true })
        assertTrue(deleted)
        assertTrue(store().all.isEmpty())
    }

    @Test
    fun `a legacy file that merely can't be opened now is kept and the failure thrown`() {
        var deleted = false
        try {
            EncryptedPrefs.migrateLegacy({ throw IllegalStateException("keystore busy") }, store(), "test", { deleted = true })
            fail("expected the failure to propagate")
        } catch (_: IllegalStateException) {
        }
        assertFalse(deleted)
    }

    @Test
    fun `an empty legacy file is just deleted`() {
        var deleted = false
        EncryptedPrefs.migrateLegacy({ emptyMap<String, Any>() }, store(), "test", { deleted = true })
        assertTrue(deleted)
    }

    @Test
    fun `the source is kept when the copy fails to commit or read back`() {
        var deleted = false
        file.failCommits = true
        EncryptedPrefs.moveIn(mapOf("a" to "1"), store(), { emptyMap<String, Any>() }, "src", "dst") { deleted = true }
        assertFalse(deleted)

        file.failCommits = false
        val prefs = store()
        EncryptedPrefs.moveIn(mapOf("a" to "1", "b" to 2), prefs, { mapOf("a" to "1") }, "src", "dst") { deleted = true }
        assertFalse("b did not read back", deleted)
    }

    @Test
    fun `moved plain values win over encrypted ones`() {
        val prefs = store()
        prefs.edit().putString("cookie", "encrypted").putInt("other", 1).commit()
        var deleted = false
        EncryptedPrefs.moveIn(mapOf("cookie" to "plain"), prefs, prefs::readBack, "plain", "enc") { deleted = true }
        assertTrue(deleted)
        assertEquals(mapOf("cookie" to "plain", "other" to 1), store().all)
    }

    private companion object {
        fun aesKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        fun macKey(): SecretKey = SecretKeySpec(ByteArray(32).also(SecureRandom()::nextBytes), "HmacSHA256")
    }

    /** An in-memory prefs file whose commits can be made to fail. */
    private class MemoryPrefs : SharedPreferences {
        val data = HashMap<String, Any?>()
        var failCommits = false

        override fun getAll(): Map<String, *> = HashMap(data)
        override fun getString(key: String?, defValue: String?) = data[key] as String? ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: Set<String>?) = data[key] as Set<String>? ?: defValues
        override fun getInt(key: String?, defValue: Int) = data[key] as Int? ?: defValue
        override fun getLong(key: String?, defValue: Long) = data[key] as Long? ?: defValue
        override fun getFloat(key: String?, defValue: Float) = data[key] as Float? ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean) = data[key] as Boolean? ?: defValue
        override fun contains(key: String?) = data.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            val changes = LinkedHashMap<String, Any?>()
            var clear = false
            fun put(key: String?, value: Any?) = apply { changes[key!!] = value }
            override fun putString(key: String?, value: String?) = put(key, value)
            override fun putStringSet(key: String?, values: Set<String>?) = put(key, values)
            override fun putInt(key: String?, value: Int) = put(key, value)
            override fun putLong(key: String?, value: Long) = put(key, value)
            override fun putFloat(key: String?, value: Float) = put(key, value)
            override fun putBoolean(key: String?, value: Boolean) = put(key, value)
            override fun remove(key: String?) = put(key, null)
            override fun clear() = apply { clear = true }
            override fun apply() {
                commit()
            }
            override fun commit(): Boolean {
                if (failCommits) return false
                if (clear) data.clear()
                changes.forEach { (k, v) -> if (v == null) data.remove(k) else data[k] = v }
                return true
            }
        }
    }
}
