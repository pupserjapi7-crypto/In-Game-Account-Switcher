/*
 * In-Game Account Switcher is a mod for Minecraft that allows you to change your logged in account in-game, without restarting Minecraft.
 * Copyright (C) 2015-2022 The_Fireplace
 * Copyright (C) 2021-2026 VidTu
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package ru.vidtu.ias.crypt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.vidtu.ias.account.MicrosoftAccount;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link LocalKeyCrypt}.
 */
class LocalKeyCryptTest {
    @TempDir
    Path tempDir;

    @Test
    void encryptsAndDecryptsWithTheSameKeyFile() {
        Path keyFile = this.tempDir.resolve("nested/ias-token.key");
        LocalKeyCrypt crypt = new LocalKeyCrypt(keyFile);
        byte[] plain = "some secret tokens".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = crypt.encrypt(plain);

        assertFalse(Arrays.equals(plain, encrypted));
        assertArrayEquals(plain, crypt.decrypt(encrypted));

        // Random IV means two encryptions differ.
        assertFalse(Arrays.equals(encrypted, crypt.encrypt(plain)));

        // Another instance using the same key file can decrypt.
        LocalKeyCrypt second = new LocalKeyCrypt(keyFile);
        assertArrayEquals(plain, second.decrypt(encrypted));
    }

    @Test
    void createsKeyFileWithOwnerOnlyPermissions() throws Exception {
        Path keyFile = this.tempDir.resolve("ias-token.key");
        LocalKeyCrypt crypt = new LocalKeyCrypt(keyFile);
        assertFalse(Files.exists(keyFile));
        crypt.encrypt(new byte[]{1, 2, 3});
        assertTrue(Files.isRegularFile(keyFile));
        assertEquals(32L, Files.size(keyFile));

        if (Files.getFileStore(keyFile).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
        }
    }

    @Test
    void damagedKeyFileIsNotOverwritten() throws Exception {
        Path keyFile = this.tempDir.resolve("damaged.key");
        byte[] damaged = new byte[10];
        Arrays.fill(damaged, (byte) 7);
        Files.write(keyFile, damaged);
        LocalKeyCrypt crypt = new LocalKeyCrypt(keyFile);

        RuntimeException error = assertThrows(RuntimeException.class, () -> crypt.decrypt(new byte[16]));
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        assertNotNull(friendly);
        assertEquals("ias.error.decrypt", friendly.key());
        assertArrayEquals(damaged, Files.readAllBytes(keyFile));
    }

    @Test
    void wrongKeyFailsWithFriendlyError() {
        LocalKeyCrypt first = new LocalKeyCrypt(this.tempDir.resolve("first.key"));
        byte[] encrypted = first.encrypt("secret".getBytes(StandardCharsets.UTF_8));
        LocalKeyCrypt second = new LocalKeyCrypt(this.tempDir.resolve("second.key"));

        RuntimeException error = assertThrows(RuntimeException.class, () -> second.decrypt(encrypted));
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        assertNotNull(friendly);
        assertEquals("ias.error.decrypt", friendly.key());
    }

    @Test
    void rejectsTooShortCiphertext() {
        LocalKeyCrypt crypt = new LocalKeyCrypt(this.tempDir.resolve("short.key"));
        assertThrows(RuntimeException.class, () -> crypt.decrypt(new byte[3]));
    }

    @Test
    void exposesCryptMetadata() {
        assertEquals("ias:localkey_crypt_v1", LocalKeyCrypt.INSTANCE.type());
        assertFalse(LocalKeyCrypt.INSTANCE.insecure());
        assertNull(LocalKeyCrypt.INSTANCE.migrate());
        assertEquals(LocalKeyCrypt.INSTANCE, new LocalKeyCrypt(null));
        assertEquals(LocalKeyCrypt.INSTANCE.hashCode(), new LocalKeyCrypt(null).hashCode());
    }

    @Test
    void roundTripsThroughTokenStorageFormat() throws Exception {
        Path keyFile = this.tempDir.resolve("format.key");
        LocalKeyCrypt crypt = new LocalKeyCrypt(keyFile);
        byte[] data = MicrosoftAccount.encodeTokens(crypt, "access-token", "M.Crefresh-token");

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            assertEquals("ias:localkey_crypt_v1", in.readUTF());
            String[] tokens = MicrosoftAccount.decodeTokens(new LocalKeyCrypt(keyFile).decrypt(in.readAllBytes()));
            assertArrayEquals(new String[]{"access-token", "M.Crefresh-token"}, tokens);
        }
    }

    @Test
    void readsTypedLocalKeyCrypt() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeUTF("ias:localkey_crypt_v1");
        }
        Crypt crypt;
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            crypt = Crypt.readType(in, () -> CompletableFuture.completedFuture(null)).getNow(null);
        }
        assertSame(LocalKeyCrypt.INSTANCE, crypt);
    }
}
