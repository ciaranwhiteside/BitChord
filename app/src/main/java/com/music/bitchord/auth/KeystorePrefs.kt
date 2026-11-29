package com.music.bitchord.auth

import android.content.SharedPreferences
import com.music.bitchord.data.DebugLog as Log
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [SharedPreferences] whose names and values are both encrypted inside an
 * ordinary private prefs [file].
 *
 * An entry is stored under the HMAC-SHA256 of its name, so a lookup needs no
 * readable name on disk, and its value is AES-256-GCM over the name, type and
 * value with a fresh IV kept in front of the ciphertext; the name rides inside
 * so [getAll] can return it. The file name and storage key are the GCM
 * associated data: an entry copied under another key, or into another file,
 * fails authentication instead of reading as something it isn't.
 *
 * An entry that fails authentication (the Keystore key was lost, say, and the
 * file restored without it) can never be read again, so it is dropped on load
 * rather than failing every launch. Anything else, such as a Keystore that is
 * merely unavailable, is thrown for [EncryptedPrefs] to handle.
 *
 * Everything is decrypted once, on construction, and served from memory: with
 * Keystore keys every cipher call is a round trip to keystore2, which reads
 * would otherwise pay on the UI thread. Writes encrypt only what they change.
 */
internal class KeystorePrefs(
    private val file: SharedPreferences,
    private val fileName: String,
    private val aes: SecretKey,
    private val mac: SecretKey,
) : SharedPreferences {

    private val values = HashMap<String, Any>()

    /** Storage key per name, so a name keeps its slot even if [mac] is ever regenerated. */
    private val slots = HashMap<String, String>()

    init {
        val unreadable = ArrayList<String>()
        for ((name, entry) in decryptAll(unreadable)) {
            slots[name] = entry.first
            values[name] = entry.second
        }
        if (unreadable.isNotEmpty()) {
            Log.w(TAG, "${unreadable.size} entries of $fileName failed authentication; dropping them")
            file.edit().apply { unreadable.forEach { remove(it) } }.commit()
        }
    }

    /** Decrypts [file] afresh rather than from memory: what a migration verifies against. */
    fun readBack(): Map<String, Any> = decryptAll(ArrayList()).mapValues { it.value.second }

    /** name to (storage key, value); storage keys that fail authentication go to [unreadable]. */
    private fun decryptAll(unreadable: MutableList<String>): Map<String, Pair<String, Any>> {
        val out = HashMap<String, Pair<String, Any>>()
        for ((slot, stored) in file.all) {
            try {
                val (name, value) = decrypt(slot, stored as String)
                out[name] = slot to value
            } catch (e: Exception) {
                if (!isUnreadable(e)) throw e
                unreadable += slot
            }
        }
        return out
    }

    private fun isUnreadable(e: Exception) =
        e is IllegalArgumentException || e is IOException || e is ClassCastException ||
            EncryptedPrefs.isUnverifiable(e)

    private fun decrypt(slot: String, stored: String): Pair<String, Any> {
        val blob = Base64.getDecoder().decode(stored)
        require(blob.size > IV_BYTES) { "too short" }
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(TAG_BITS, blob, 0, IV_BYTES))
        cipher.updateAAD(aad(slot))
        val input = DataInputStream(cipher.doFinal(blob, IV_BYTES, blob.size - IV_BYTES).inputStream())
        val name = input.readText()
        val value: Any = when (input.readByte().toInt().toChar()) {
            's' -> input.readText()
            'S' -> List(input.readInt()) { input.readText() }.toSet()
            'i' -> input.readInt()
            'l' -> input.readLong()
            'f' -> input.readFloat()
            'b' -> input.readBoolean()
            else -> throw IOException("unknown value type")
        }
        return name to value
    }

    private fun encrypt(slot: String, name: String, value: Any): String {
        val plain = ByteArrayOutputStream().also { bytes ->
            DataOutputStream(bytes).use { out ->
                out.writeText(name)
                when (value) {
                    is String -> { out.writeByte('s'.code); out.writeText(value) }
                    is Set<*> -> { out.writeByte('S'.code); out.writeInt(value.size); value.forEach { out.writeText(it as String) } }
                    is Int -> { out.writeByte('i'.code); out.writeInt(value) }
                    is Long -> { out.writeByte('l'.code); out.writeLong(value) }
                    is Float -> { out.writeByte('f'.code); out.writeFloat(value) }
                    is Boolean -> { out.writeByte('b'.code); out.writeBoolean(value) }
                    else -> error("unsupported value type ${value.javaClass}")
                }
            }
        }.toByteArray()
        val cipher = Cipher.getInstance(AES_GCM)
        // No IV passed: the provider draws a random one, and the Keystore refuses a caller's.
        cipher.init(Cipher.ENCRYPT_MODE, aes)
        cipher.updateAAD(aad(slot))
        val sealed = cipher.doFinal(plain)
        check(cipher.iv.size == IV_BYTES) { "unexpected IV size" }
        return Base64.getEncoder().encodeToString(cipher.iv + sealed)
    }

    private fun slotFor(name: String): String {
        val digest = Mac.getInstance(HMAC).apply { init(mac) }.doFinal(name.toByteArray(Charsets.UTF_8))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    private fun aad(slot: String) = "$fileName/$slot".toByteArray(Charsets.UTF_8)

    private fun get(key: String?): Any? = synchronized(this) { values[key ?: return null] }

    override fun getAll(): Map<String, *> = synchronized(this) { HashMap(values) }

    override fun getString(key: String?, defValue: String?): String? = get(key) as String? ?: defValue

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: Set<String>?): Set<String>? =
        (get(key) as Set<String>?)?.toSet() ?: defValues

    override fun getInt(key: String?, defValue: Int): Int = get(key) as Int? ?: defValue

    override fun getLong(key: String?, defValue: Long): Long = get(key) as Long? ?: defValue

    override fun getFloat(key: String?, defValue: Float): Float = get(key) as Float? ?: defValue

    override fun getBoolean(key: String?, defValue: Boolean): Boolean = get(key) as Boolean? ?: defValue

    override fun contains(key: String?): Boolean = get(key) != null

    override fun edit(): SharedPreferences.Editor = Editor()

    // No caller listens to a credential store; failing loudly beats a listener that never fires.
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
        throw UnsupportedOperationException("KeystorePrefs has no change listeners")
    }

    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
        throw UnsupportedOperationException("KeystorePrefs has no change listeners")
    }

    private inner class Editor : SharedPreferences.Editor {
        /** A null value is a removal. */
        private val changes = LinkedHashMap<String, Any?>()
        private var clear = false

        private fun put(key: String?, value: Any?): SharedPreferences.Editor {
            synchronized(this) { changes[requireNotNull(key)] = value }
            return this
        }

        override fun putString(key: String?, value: String?) = put(key, value)
        override fun putStringSet(key: String?, values: Set<String>?) = put(key, values?.toSet())
        override fun putInt(key: String?, value: Int) = put(key, value)
        override fun putLong(key: String?, value: Long) = put(key, value)
        override fun putFloat(key: String?, value: Float) = put(key, value)
        override fun putBoolean(key: String?, value: Boolean) = put(key, value)
        override fun remove(key: String?) = put(key, null)

        override fun clear(): SharedPreferences.Editor {
            synchronized(this) { clear = true }
            return this
        }

        override fun commit(): Boolean = write { it.commit() }

        override fun apply() {
            write { it.apply(); true }
        }

        /**
         * Encrypts every change before touching memory or the file, so a
         * Keystore failure part-way leaves both as they were; like a failed
         * disk write, that is reported as a false commit rather than thrown.
         */
        private fun write(persist: (SharedPreferences.Editor) -> Boolean): Boolean = synchronized(this@KeystorePrefs) {
            val (clear, changes) = synchronized(this) { clear to LinkedHashMap(changes) }
            val slotsAfter = if (clear) HashMap() else HashMap(slots)
            val sealed = try {
                changes.mapNotNull { (name, value) ->
                    value ?: return@mapNotNull null
                    val slot = slotsAfter.getOrPut(name) { slotFor(name) }
                    slot to encrypt(slot, name, value)
                }
            } catch (e: Exception) {
                Log.w(TAG, "could not encrypt a write to $fileName: ${e.javaClass.name}: ${e.message}")
                return@synchronized false
            }
            val edit = file.edit()
            if (clear) {
                edit.clear()
                values.clear()
            }
            for ((name, value) in changes) {
                if (value == null) {
                    slotsAfter.remove(name)?.let(edit::remove)
                    values.remove(name)
                } else {
                    values[name] = value
                }
            }
            sealed.forEach { (slot, text) -> edit.putString(slot, text) }
            slots.clear()
            slots.putAll(slotsAfter)
            persist(edit)
        }
    }

    private companion object {
        const val TAG = "BitChord"
        const val AES_GCM = "AES/GCM/NoPadding"
        const val HMAC = "HmacSHA256"
        const val IV_BYTES = 12
        const val TAG_BITS = 128

        // Length-prefixed rather than writeUTF, which caps a string at 64 KB.
        fun DataOutputStream.writeText(text: String) {
            val bytes = text.toByteArray(Charsets.UTF_8)
            writeInt(bytes.size)
            write(bytes)
        }

        fun DataInputStream.readText(): String =
            String(ByteArray(readInt()).also { readFully(it) }, Charsets.UTF_8)
    }
}
