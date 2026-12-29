package io.github.viperboss.nknguard.core

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The only persistent copy of the phone identity. NKG1 used a shared Android
 * Keystore alias. Never recreate or remove that alias: other profiles, including
 * archived ones, may still depend on it. New profiles and confirmed replacements
 * use a fresh NKG2 alias scoped to a single local NAS slot.
 */
class SecretVault internal constructor(
    directory: File,
    private val profileId: String = "legacy",
    private val keys: Keys = AndroidKeys,
) {
    private val file = File(directory, "secrets.bin")
    private val profile = File(directory, "core/profile.json")

    class VaultException(message: String, cause: Throwable? = null) : Exception(message, cause)

    internal interface Keys {
        fun existing(alias: String): SecretKey
        fun create(alias: String): SecretKey
        fun discardUncommitted(alias: String)
    }

    private data class Format(val alias: String, val header: ByteArray, val aad: ByteArray)

    // Keep only ciphertext and fingerprints between core events. A confirmed
    // reset is staged in memory until a new key and ciphertext are both ready.
    private data class Snapshot(
        val raw: ByteArray?,
        val format: Format?,
        val identity: Map<String, ByteArray> = emptyMap(),
    )
    private var loaded: Snapshot? = null

    init {
        require(profileId == "legacy" || profileId.matches(Regex("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")))
    }

    private fun v2(id: ByteArray): Format {
        val suffix = id.joinToString("") { "%02x".format(it) }
        val alias = "nknguard.secrets.v2.$profileId.$suffix"
        return Format(alias, V2 + id, alias.toByteArray(Charsets.US_ASCII))
    }

    private fun readCiphertext(): ByteArray? {
        if (Files.notExists(file.toPath())) return null
        try {
            require(file.isFile && file.length() <= MAX_BYTES)
            return file.readBytes()
        } catch (error: Exception) {
            throw VaultException("无法访问凭据文件，请检查手机存储后重试", error)
        }
    }

    /** An unlock failure cannot replace an identity. Even after explicit
     * confirmation, always retry the original file before staging recovery. */
    @Synchronized
    fun load(resetIfUnreadable: Boolean = false, hasSavedNas: Boolean = false): Map<String, String> {
        loaded = null
        val raw = readCiphertext()
        if (raw == null) {
            if (!resetIfUnreadable && (hasSavedNas || !Files.notExists(profile.toPath()))) {
                throw VaultException("找不到这台 NAS 的配对凭据")
            }
            loaded = Snapshot(null, null)
            return emptyMap()
        }
        try {
            val magic = raw.copyOfRange(0, V2.size)
            val format = when {
                magic.contentEquals(V1.header) -> V1
                magic.contentEquals(V2) -> v2(raw.copyOfRange(V2.size, V2.size + KEY_ID_BYTES))
                else -> error("bad vault header")
            }
            val ivLength = raw[format.header.size].toInt() and 255
            val start = format.header.size + 1
            require(ivLength > 0 && start + ivLength + 16 <= raw.size)
            val iv = raw.copyOfRange(start, start + ivLength)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keys.existing(format.alias), GCMParameterSpec(128, iv))
            cipher.updateAAD(format.aad)
            val plain = cipher.doFinal(raw, start + ivLength, raw.size - start - ivLength)
            val values = try {
                val json = JSONObject(String(plain, Charsets.UTF_8))
                json.keys().asSequence().associateWith { json.getString(it) }
            } finally {
                plain.fill(0)
            }
            loaded = Snapshot(raw, format, identity(values))
            return values
        } catch (error: Exception) {
            if (!resetIfUnreadable) throw VaultException("无法读取本机配对凭据", error)
            loaded = Snapshot(raw, null)
            return emptyMap()
        }
    }

    @Synchronized
    fun save(values: Map<String, String>) {
        val old = loaded ?: throw VaultException("请先读取本机凭据")
        val identity = try { identity(values) } catch (error: Exception) {
            throw VaultException("凭据不完整，已取消保存", error)
        }
        // The core creates its three identity keys in consecutive writes.
        // Subsequent joins, rotations and forgetting may only affect membership.
        if (old.identity.any { (name, hash) -> !hash.contentEquals(identity[name]) }) {
            throw VaultException("设备身份已变化，已取消保存")
        }
        val format = old.format ?: v2(ByteArray(KEY_ID_BYTES).also { SecureRandom().nextBytes(it) })
        var created = false
        var committed = false
        try {
            val key = if (old.format == null) keys.create(format.alias).also { created = true }
                else keys.existing(format.alias)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(format.aad)
            val plain = JSONObject(values).toString().toByteArray(Charsets.UTF_8)
            val sealed = try { cipher.doFinal(plain) } finally { plain.fill(0) }
            val iv = cipher.iv
            val raw = format.header + iv.size.toByte() + iv + sealed
            require(raw.size <= MAX_BYTES)
            synchronized(commitLock) {
                if (!old.raw.contentEquals(readCiphertext())) throw VaultException("凭据文件已变化，请重新读取")
                val directory = file.parentFile!!
                directory.mkdirs()
                val temporary = File(directory, file.name + ".tmp")
                try {
                    writeAndSync(temporary, raw)
                    if (old.raw != null && old.format == null) {
                        val archive = File.createTempFile("secrets.unreadable.", "", directory)
                        writeAndSync(archive, old.raw)
                    }
                    Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                    committed = true
                    loaded = Snapshot(raw, format, identity)
                } finally {
                    if (!committed) temporary.delete()
                }
            }
        } catch (error: VaultException) {
            throw error
        } catch (error: Exception) {
            throw VaultException("无法保存本机凭据，请解锁手机并检查存储后重试", error)
        } finally {
            if (created && !committed) runCatching { keys.discardUncommitted(format.alias) }
        }
    }

    private fun writeAndSync(target: File, bytes: ByteArray) {
        target.outputStream().use { out ->
            out.write(bytes)
            out.fd.sync()
        }
    }

    /** Validate the core's encoded values before it can silently regenerate a
     * missing seed. An interrupted first boot may have a root but no join yet. */
    private fun identity(values: Map<String, String>): Map<String, ByteArray> {
        require("root.seed" in values)
        if ("join.secret" in values) require("wireguard.key" in values && "nkn.seed" in values)
        val result = mutableMapOf<String, ByteArray>()
        val base64 = Base64.getDecoder()
        for ((name, value) in values) {
            val bytes = base64.decode(value)
            try {
                when (name) {
                    "root.seed", "nkn.seed" -> require(bytes.size == 32)
                    "wireguard.key" -> {
                        val decoded = base64.decode(String(bytes, Charsets.US_ASCII).trim())
                        try { require(decoded.size == 32) } finally { decoded.fill(0) }
                    }
                    "join.secret" -> require(bytes.isNotEmpty())
                }
                if (name in IDENTITY_KEYS) result[name] = MessageDigest.getInstance("SHA-256").digest(bytes)
            } finally {
                bytes.fill(0)
            }
        }
        return result
    }

    private object AndroidKeys : Keys {
        private fun store() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

        override fun existing(alias: String): SecretKey =
            store().getKey(alias, null) as? SecretKey ?: throw VaultException("系统密钥暂不可用")

        override fun create(alias: String): SecretKey {
            check(alias != V1.alias && !store().containsAlias(alias))
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            generator.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            return generator.generateKey()
        }

        override fun discardUncommitted(alias: String) {
            check(alias != V1.alias)
            store().deleteEntry(alias)
        }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_ID_BYTES = 16
        private const val MAX_BYTES = 256 * 1024
        private val commitLock = Any()
        private val IDENTITY_KEYS = setOf("root.seed", "wireguard.key", "nkn.seed")
        private val V1 = Format("nknguard.secrets.v1", "NKG1".toByteArray(), "nknguard-secrets-v1".toByteArray())
        private val V2 = "NKG2".toByteArray(Charsets.US_ASCII)
    }
}
