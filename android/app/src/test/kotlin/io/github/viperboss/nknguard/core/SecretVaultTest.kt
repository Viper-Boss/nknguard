package io.github.viperboss.nknguard.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.KeyStoreException
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class SecretVaultTest {
    @get:Rule val folder = TemporaryFolder()

    private val oldAlias = "nknguard.secrets.v1"
    private val office = "eda6f7eb-f683-4004-91a8-f22763f40dc1"
    private val keys = TestKeys()
    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
    private fun seed(byte: Int) = b64(ByteArray(32) { byte.toByte() })
    private val original = mapOf(
        "root.seed" to seed(1),
        "wireguard.key" to b64((seed(2) + "\n").toByteArray()),
        "nkn.seed" to seed(3),
        "join.secret" to b64("demo membership".toByteArray()),
    )
    private val fresh = mapOf("root.seed" to seed(7))
    private fun vault(dir: File, slot: String = "legacy") = SecretVault(dir, slot, keys)
    private fun expectFailure(block: () -> Unit) {
        assertThrows(SecretVault.VaultException::class.java) { block() }
    }

    private class TestKeys : SecretVault.Keys {
        val entries = mutableMapOf<String, SecretKey>()
        val unavailable = mutableSetOf<String>()
        val discarded = mutableListOf<String>()
        var creationBlocked = false

        override fun existing(alias: String): SecretKey {
            if (alias in unavailable) throw KeyStoreException("locked")
            return entries[alias] ?: throw KeyStoreException("missing")
        }

        override fun create(alias: String): SecretKey {
            if (creationBlocked) throw KeyStoreException("unavailable")
            check(alias !in entries)
            return KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { entries[alias] = it }
        }

        override fun discardUncommitted(alias: String) {
            discarded += alias
            checkNotNull(entries.remove(alias))
        }
    }

    // Write the exact 0.2.26 framing independently of the code under test.
    private fun legacy(dir: File, values: Map<String, String> = original): File {
        val key = keys.entries[oldAlias] ?: keys.create(oldAlias)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD("nknguard-secrets-v1".toByteArray())
        val sealed = cipher.doFinal(JSONObject(values).toString().toByteArray())
        return File(dir, "secrets.bin").apply {
            writeBytes("NKG1".toByteArray() + cipher.iv.size.toByte() + cipher.iv + sealed)
        }
    }

    @Test fun legacyProfileKeepsItsKeyAndFormatAfterMembershipChange() {
        val dir = folder.newFolder()
        val file = legacy(dir)
        val vault = vault(dir)
        assertEquals(original, vault.load(hasSavedNas = true))
        vault.save(original - "join.secret")
        assertArrayEquals("NKG1".toByteArray(), file.readBytes().take(4).toByteArray())
        assertEquals(original - "join.secret", vault(dir).load())
        assertEquals(setOf(oldAlias), keys.entries.keys)
        assertTrue(keys.discarded.isEmpty())
    }

    @Test fun temporaryFailureNeverReplacesTheOriginal() {
        val dir = folder.newFolder()
        val file = legacy(dir)
        val before = file.readBytes()
        val vault = vault(dir)
        keys.unavailable += oldAlias
        repeat(2) { expectFailure { vault.load() } }
        expectFailure { vault.save(fresh) }
        assertArrayEquals(before, file.readBytes())
        keys.unavailable.clear()
        assertEquals(original, vault.load(resetIfUnreadable = true))
        assertEquals(listOf("secrets.bin"), dir.list()!!.toList())
        assertEquals(setOf(oldAlias), keys.entries.keys)
    }

    @Test fun confirmedRecoveryRetainsDamagedBytesAndOnlyTouchesSelectedProfile() {
        val dir = folder.newFolder()
        val other = folder.newFolder()
        val file = legacy(dir)
        legacy(other)
        val vault = vault(dir, office)
        val broken = file.readBytes().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        file.writeBytes(broken)
        expectFailure { vault.load() }
        assertTrue(vault.load(resetIfUnreadable = true).isEmpty())
        assertArrayEquals(broken, file.readBytes())
        vault.save(fresh)
        val archive = dir.listFiles()!!.single { it.name.startsWith("secrets.unreadable.") }
        assertArrayEquals(broken, archive.readBytes())
        assertEquals(fresh, vault(dir, office).load())
        assertEquals(original, vault(other).load())
        assertTrue(keys.discarded.isEmpty())
    }

    @Test fun permanentlyInvalidatedKeyCanBeReplacedWithoutTouchingOtherKeys() {
        val dir = folder.newFolder()
        val other = folder.newFolder()
        legacy(dir)
        legacy(other)
        val old = keys.entries.getValue(oldAlias)
        keys.unavailable += oldAlias
        val vault = vault(dir)
        expectFailure { vault.load() }
        assertTrue(vault.load(resetIfUnreadable = true).isEmpty())
        vault.save(fresh)
        assertEquals(fresh, vault(dir).load())
        val replacement = keys.entries.keys.single { it != oldAlias }
        assertTrue(replacement.startsWith("nknguard.secrets.v2.legacy."))
        keys.unavailable += replacement
        assertTrue(vault.load(resetIfUnreadable = true).isEmpty())
        vault.save(original)
        assertEquals(original, vault(dir).load())
        assertEquals(3, keys.entries.size)
        assertSame(old, keys.entries.getValue(oldAlias))
        keys.unavailable.clear()
        assertEquals(original, vault(other, office).load())
        assertTrue(keys.discarded.isEmpty())
    }

    @Test fun failedRecoveryAndInterruptedConfirmationLeaveOriginalInPlace() {
        val dir = folder.newFolder()
        val file = legacy(dir)
        val originalBytes = file.readBytes()
        keys.unavailable += oldAlias
        val vault = vault(dir)
        assertTrue(vault.load(resetIfUnreadable = true).isEmpty())
        expectFailure { vault(dir).load() } // simulate a restart before saving
        keys.creationBlocked = true
        expectFailure { vault.save(fresh) }
        assertArrayEquals(originalBytes, file.readBytes())
        assertEquals(listOf("secrets.bin"), dir.list()!!.toList())
        keys.unavailable.clear()
        assertEquals(original, vault(dir).load())
    }

    @Test fun restoredVaultWinsOverInFlightRecoveryAndUnusedAliasIsRemoved() {
        val dir = folder.newFolder()
        val file = legacy(dir)
        val originalBytes = file.readBytes()
        file.writeText("damaged")
        val vault = vault(dir)
        vault.load(resetIfUnreadable = true)
        file.writeBytes(originalBytes)
        expectFailure { vault.save(fresh) }
        assertEquals(original, vault(dir).load())
        assertEquals(setOf(oldAlias), keys.entries.keys)
        assertNotEquals(oldAlias, keys.discarded.single())
    }

    @Test fun v2PinsSlotAndDoesNotCreateKeysWhileReading() {
        val dir = folder.newFolder()
        val vault = vault(dir, office)
        assertTrue(vault.load().isEmpty())
        vault.save(original)
        val file = File(dir, "secrets.bin")
        val raw = file.readBytes()
        assertArrayEquals("NKG2".toByteArray(), raw.copyOfRange(0, 4))
        assertTrue(keys.entries.keys.single().startsWith("nknguard.secrets.v2.$office."))
        assertEquals(original, vault(dir, office).load())
        expectFailure { vault(dir, "legacy").load() }
        file.writeBytes(raw.also { it[4] = (it[4].toInt() xor 1).toByte() })
        expectFailure { vault(dir, office).load() }
        assertEquals(1, keys.entries.size)
        assertThrows(IllegalArgumentException::class.java) { vault(dir, "../legacy") }
    }

    @Test fun firstBootCanResumeAndExistingIdentityCannotBeOverwritten() {
        val dir = folder.newFolder()
        val root = original.filterKeys { it == "root.seed" }
        val withWG = root + ("wireguard.key" to original.getValue("wireguard.key"))
        val start = vault(dir)
        start.load()
        start.save(root)
        val resumed = vault(dir)
        assertEquals(root, resumed.load())
        resumed.save(withWG)
        resumed.save(original - "join.secret")
        resumed.save(original)
        expectFailure { resumed.save(root) }
        expectFailure { resumed.save(original + fresh) }
        expectFailure { start.save(withWG) } // late event from the previous core
        assertEquals(original, vault(dir).load())
        assertEquals(1, keys.entries.size)
    }

    @Test fun authenticatedButIncompleteCredentialsDoNotRegenerateIdentity() {
        val dir = folder.newFolder()
        for (invalid in listOf(
            original - "root.seed",
            original - "wireguard.key",
            original - "nkn.seed",
            original + ("nkn.seed" to "bad"),
            original + ("wireguard.key" to seed(5)),
            original + ("join.secret" to ""),
        )) {
            val before = legacy(dir, invalid).readBytes()
            val vault = vault(dir)
            expectFailure { vault.load() }
            expectFailure { vault.save(fresh) }
            assertArrayEquals(before, File(dir, "secrets.bin").readBytes())
        }
    }

    @Test fun onlyNewProfilesMayStartEmptyWithoutConsent() {
        val dir = folder.newFolder()
        val vault = vault(dir)
        assertTrue(vault.load().isEmpty())
        expectFailure { vault.load(hasSavedNas = true) }
        File(dir, "core").mkdir()
        File(dir, "core/profile.json").writeText("{}")
        expectFailure { vault.load() }
        assertTrue(vault.load(resetIfUnreadable = true).isEmpty())
        File(dir, "secrets.bin").mkdir()
        expectFailure { vault.load(resetIfUnreadable = true) }
        assertTrue(keys.entries.isEmpty())
    }
}
