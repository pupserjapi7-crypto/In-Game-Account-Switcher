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

package ru.vidtu.ias.account;

import org.junit.jupiter.api.Test;
import ru.vidtu.ias.auth.microsoft.fields.MCProfile;
import ru.vidtu.ias.auth.microsoft.fields.MCSession;
import ru.vidtu.ias.crypt.DummyCrypt;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link MicrosoftAccount} token handling and re-login detection.
 */
class MicrosoftAccountTest {
    private static String jwt(long exp) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoder.encodeToString(("{\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".signature";
    }

    private static byte[] encryptedTokens(byte[] data) throws Exception {
        try (java.io.DataInputStream in = new java.io.DataInputStream(new java.io.ByteArrayInputStream(data))) {
            assertEquals("ias:dummy_crypt_v1", in.readUTF());
            return DummyCrypt.INSTANCE.decrypt(in.readAllBytes());
        }
    }

    @Test
    void encodesAndDecodesTokens() throws Exception {
        String access = "a".repeat(3000) + ".access";
        String refresh = "M.C" + "r".repeat(1500);
        byte[] data = MicrosoftAccount.encodeTokens(DummyCrypt.INSTANCE, access, refresh);
        assertArrayEquals(new String[]{access, refresh}, MicrosoftAccount.decodeTokens(encryptedTokens(data)));
    }

    @Test
    void decodeRejectsTruncatedOrTrailingData() throws Exception {
        byte[] valid = encryptedTokens(MicrosoftAccount.encodeTokens(DummyCrypt.INSTANCE, "access", "refresh"));
        assertArrayEquals(new String[]{"access", "refresh"}, MicrosoftAccount.decodeTokens(valid));
        byte[] trailing = new byte[valid.length + 1];
        System.arraycopy(valid, 0, trailing, 0, valid.length);
        trailing[valid.length] = 42;
        assertThrows(RuntimeException.class, () -> MicrosoftAccount.decodeTokens(trailing));
        assertThrows(RuntimeException.class, () -> MicrosoftAccount.decodeTokens(new byte[0]));
        assertThrows(RuntimeException.class, () -> MicrosoftAccount.decodeTokens(new byte[]{0, 1, 2}));
    }

    @Test
    void recognizesReauthErrors() {
        assertFalse(MicrosoftAccount.isReauthRequired(new FriendlyException("x", "ias.error.tokenExpired")));
        assertFalse(MicrosoftAccount.isReauthRequired(new FriendlyException("x", "ias.error.tokenRefresh")));
        assertTrue(MicrosoftAccount.isReauthRequired(new FriendlyException("x", "ias.error.tokenRefreshExpired")));
        assertTrue(MicrosoftAccount.isReauthRequired(new RuntimeException("wrap",
                new FriendlyException("x", "ias.error.tokenRefreshExpired"))));
        assertFalse(MicrosoftAccount.isReauthRequired(null));
        assertFalse(MicrosoftAccount.isReauthRequired(new RuntimeException("plain")));
        assertFalse(MicrosoftAccount.isReauthRequired(new FriendlyException("x", "ias.error.connect")));
        assertFalse(MicrosoftAccount.isReauthRequired(new FriendlyException("x", "ias.error.token")));
    }

    @Test
    void expiredAccessWithoutRefreshMarksReauth() {
        String expired = jwt(System.currentTimeMillis() / 1000L - 60L);
        MCSession session = new MCSession(expired, "", new MCProfile(UUID.randomUUID(), "Tester"));
        MicrosoftAccount account = MicrosoftAccount.fromSession(DummyCrypt.INSTANCE, session);
        assertFalse(account.needsReauth());
        assertTrue(account.unlockSilently());
        assertFalse(account.shouldRenew());
        assertTrue(account.needsReauth());
        assertFalse(account.renewIfNeeded().join());
        assertEquals("Tester", account.name());
    }

    @Test
    void validRefreshNotRenewedEarly() {
        String access = jwt(System.currentTimeMillis() / 1000L + 48L * 3600L);
        MCSession session = new MCSession(access, "M.Crefresh", new MCProfile(UUID.randomUUID(), "Tester"));
        MicrosoftAccount account = MicrosoftAccount.fromSession(DummyCrypt.INSTANCE, session);
        assertTrue(account.unlockSilently());
        assertFalse(account.shouldRenew());
        assertFalse(account.renewIfNeeded().join());
        assertFalse(account.needsReauth());
    }

    @Test
    void expiringAccessWithRefreshNeedsRenewal() {
        String access = jwt(System.currentTimeMillis() / 1000L + 60L);
        MCSession session = new MCSession(access, "M.Crefresh", new MCProfile(UUID.randomUUID(), "Tester"));
        MicrosoftAccount account = MicrosoftAccount.fromSession(DummyCrypt.INSTANCE, session);
        assertTrue(account.unlockSilently());
        assertTrue(account.shouldRenew());
        assertFalse(account.needsReauth());
    }

    @Test
    void offlineAccountsNeverNeedReauth() {
        OfflineAccount offline = new OfflineAccount("Offline", null);
        assertFalse(offline.needsReauth());
    }
}
