package com.music.bitchord.auth

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.music.bitchord.data.DebugLog as Log
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Stores encrypted with Android Keystore keys that degrade to a plain file
 * rather than failing launch.
 *
 * Each store is a [KeystorePrefs] in `${name}_ks`: AES-256-GCM values under
 * HMAC-SHA256 names, both keys held by the Keystore and never leaving the
 * device. Anything that restores the file without them (auto-backup, a device
 * transfer) leaves entries nothing can authenticate, and those are dropped
 * rather than failing every launch.
 *
 * The stores used to be androidx.security EncryptedSharedPreferences files
 * under `name` itself, a library Google has deprecated. Their contents are
 * copied over once, verified, and only then deleted, so an update never signs
 * anyone out. A restored one whose keyset no Keystore key can unwrap (keymint's
 * `VERIFICATION_FAILED`, once measured on-device on every launch) is
 * unreadable either way and is just deleted.
 *
 * A Keystore that can't be used at all, which a handful of OEM builds ship,
 * still degrades to the plain file, and what that file collects meanwhile is
 * moved in once the Keystore works again.
 */
internal object EncryptedPrefs {

    private const val TAG = "BitChord"

    /** Tink's own entry inside a legacy EncryptedSharedPreferences file; its presence is what marks one. */
    private const val KEYSET_ENTRY = "__androidx_security_crypto_encrypted_prefs_key_keyset__"

    private const val KEYSTORE = "AndroidKeyStore"
    private const val AES_ALIAS = "bitchord_prefs_aes"
    private const val MAC_ALIAS = "bitchord_prefs_hmac"

    /** One store per file per process; every failed open was a Keystore round trip. */
    private val opened = HashMap<String, SharedPreferences>()

    /** One [KeystorePrefs] per file, shared by [open] and [openSecure] so their in-memory copies never diverge. */
    private val stores = HashMap<String, KeystorePrefs>()

    @Synchronized
    fun open(context: Context, name: String, plainName: String): SharedPreferences =
        opened.getOrPut(name) { resolve(context.applicationContext, name, plainName) }

    /**
     * Encrypted-only store for secrets that must never have a plaintext
     * fallback. Returns null when the Keystore cannot initialize or read;
     * callers must fail closed rather than write a plaintext copy.
     */
    fun openSecure(context: Context, name: String): SharedPreferences? =
        runCatching { create(context.applicationContext, name) }
            .onFailure { Log.w(TAG, "$name unavailable: ${describe(it)}") }
            .getOrNull()

    private fun resolve(context: Context, name: String, plainName: String): SharedPreferences {
        val encrypted = try {
            create(context, name)
        } catch (e: Throwable) {
            Log.w(TAG, "Keystore prefs unavailable for $name, falling back: ${describe(e)}")
            return context.getSharedPreferences(plainName, Context.MODE_PRIVATE)
        }
        // After create's legacy migration, so these win: while the fallback was in use it was the only store written.
        moveIn(
            entries = context.getSharedPreferences(plainName, Context.MODE_PRIVATE).all,
            target = encrypted,
            readBack = encrypted::readBack,
            from = plainName,
            to = name,
            deleteSource = { wipe(context, plainName) },
        )
        return encrypted
    }

    @Synchronized
    private fun create(context: Context, name: String): KeystorePrefs = stores.getOrPut(name) {
        val (aes, mac) = keys()
        val fileName = "${name}_ks"
        val store = KeystorePrefs(context.getSharedPreferences(fileName, Context.MODE_PRIVATE), fileName, aes, mac)
        if (context.getSharedPreferences(name, Context.MODE_PRIVATE).contains(KEYSET_ENTRY)) {
            migrateLegacy(
                readLegacy = { legacyStore(context, name).all },
                store = store,
                name = name,
                deleteLegacy = { wipe(context, name) },
            )
        }
        store
    }

    /** The two Keystore keys every store shares, generated on first use. */
    private fun keys(): Pair<SecretKey, SecretKey> {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        val aes = keyStore.getKey(AES_ALIAS, null) as SecretKey?
            ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
                init(
                    KeyGenParameterSpec.Builder(AES_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build(),
                )
                generateKey()
            }
        val mac = keyStore.getKey(MAC_ALIAS, null) as SecretKey?
            ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE).run {
                init(KeyGenParameterSpec.Builder(MAC_ALIAS, KeyProperties.PURPOSE_SIGN).build())
                generateKey()
            }
        return aes to mac
    }

    /**
     * Copies a legacy EncryptedSharedPreferences store into [store], deleting
     * it only once every entry reads back.
     *
     * A keyset that fails verification will never decrypt, so that file is
     * deleted as the old repair did. Any other failure (a Keystore that is
     * merely unavailable) is thrown with the file kept: a store built without
     * it would be written to, and the next launch's migration would then
     * overwrite those writes with the older values.
     *
     * shortcut: security-crypto stays a dependency only for this read-once path,
     * drop it and this function a few releases after this one has shipped.
     */
    internal fun migrateLegacy(
        readLegacy: () -> Map<String, *>,
        store: KeystorePrefs,
        name: String,
        deleteLegacy: () -> Unit,
    ) {
        val entries = try {
            readLegacy()
        } catch (e: Throwable) {
            if (!isUnverifiable(e)) throw e
            Log.w(TAG, "$name's keyset no longer matches this device's Keystore (${describe(e)}); deleting it")
            deleteLegacy()
            return
        }
        if (entries.isEmpty()) {
            deleteLegacy()
            return
        }
        moveIn(entries, store, store::readBack, name, "${name}_ks", deleteLegacy)
    }

    private fun legacyStore(context: Context, name: String): SharedPreferences =
        EncryptedSharedPreferences.create(
            context,
            name,
            MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )

    /** Cleared before deleting: the process keeps serving its cached copy of a prefs file after the file is gone. */
    private fun wipe(context: Context, name: String) {
        context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        context.deleteSharedPreferences(name)
    }

    /**
     * Moves [entries] from the store named [from] into [target], then deletes
     * the source.
     *
     * Moved values win over ones already in [target]. The source is deleted
     * only after every value reads back through [readBack], so a failure
     * part-way leaves it as the source of truth and the next launch tries again.
     */
    internal fun moveIn(
        entries: Map<String, *>,
        target: SharedPreferences,
        readBack: () -> Map<String, *>,
        from: String,
        to: String,
        deleteSource: () -> Unit,
    ) {
        if (entries.isEmpty()) return
        val edit = target.edit()
        for ((key, value) in entries) {
            when (value) {
                is String -> edit.putString(key, value)
                is Boolean -> edit.putBoolean(key, value)
                is Int -> edit.putInt(key, value)
                is Long -> edit.putLong(key, value)
                is Float -> edit.putFloat(key, value)
                is Set<*> -> edit.putStringSet(key, value.filterIsInstance<String>().toSet())
            }
        }
        if (!edit.commit()) {
            Log.w(TAG, "could not write $from into $to; keeping $from")
            return
        }
        val stored = readBack()
        val unmatched = entries.keys.filter { stored[it] != entries[it] }
        if (unmatched.isNotEmpty()) {
            Log.w(TAG, "${unmatched.size} of ${entries.size} entries from $from did not read back; keeping $from")
            return
        }
        deleteSource()
        Log.d(TAG, "moved ${entries.size} entries from $from into $to")
    }

    /**
     * Whether [e] says stored data failed verification, which no retry can
     * change, as opposed to a Keystore that is merely unavailable.
     */
    internal fun isUnverifiable(e: Throwable): Boolean = causes(e).any {
        it is javax.crypto.AEADBadTagException ||
            it.javaClass.name.endsWith("InvalidProtocolBufferException") ||
            // android.security.KeyStoreException is API 33+; matched by name so older devices never load it.
            (it.javaClass.name == "android.security.KeyStoreException" &&
                it.message.orEmpty().contains("VERIFICATION_FAILED", ignoreCase = true))
    }

    private fun describe(e: Throwable): String =
        causes(e).joinToString(" <- ") { "${it.javaClass.name}: ${it.message}" }

    private fun causes(e: Throwable): List<Throwable> =
        generateSequence(e) { it.cause?.takeIf { cause -> cause !== it } }.take(8).toList()
}
