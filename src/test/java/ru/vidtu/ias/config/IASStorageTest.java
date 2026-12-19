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

package ru.vidtu.ias.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.vidtu.ias.account.MicrosoftAccount;
import ru.vidtu.ias.auth.microsoft.fields.MCProfile;
import ru.vidtu.ias.auth.microsoft.fields.MCSession;
import ru.vidtu.ias.crypt.DummyCrypt;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link IASStorage} and the token renewal config in {@link IASConfig}.
 */
class IASStorageTest {
    @TempDir
    Path tempDir;

    @BeforeEach
    @AfterEach
    void resetStatics() {
        IASStorage.ACCOUNTS.clear();
        IASStorage.gameDisclaimerShown = false;
        IASConfig.renewTokens = true;
        IASConfig.renewIntervalMinutes = 30;
    }

    private static MicrosoftAccount account(String uuid, String name) {
        return MicrosoftAccount.fromSession(DummyCrypt.INSTANCE,
                new MCSession("access-" + name, "M.Crefresh-" + name, new MCProfile(UUID.fromString(uuid), name)));
    }

    @Test
    void storageRoundTrip() {
        Path gameDir = this.tempDir.resolve("game");
        MicrosoftAccount account = account("12345678-1234-4234-8234-123456789012", "PlayerOne");
        IASStorage.ACCOUNTS.add(account);

        IASStorage.disclaimers(gameDir);
        IASStorage.save(gameDir);
        Path folder = gameDir.resolve("_IAS_ACCOUNTS_DO_NOT_SEND_TO_ANYONE");
        assertTrue(Files.isRegularFile(folder.resolve("READ_ME_IMPORTANT.txt")));
        assertTrue(Files.isRegularFile(folder.resolve("ПРОЧТИ_МЕНЯ_ВАЖНО.txt")));
        assertTrue(Files.isRegularFile(folder.resolve(".hidden/accounts_v1.do_not_send_to_anyone")));

        IASStorage.ACCOUNTS.clear();
        IASStorage.load(gameDir);
        assertEquals(1, IASStorage.ACCOUNTS.size());
        MicrosoftAccount loaded = assertInstanceOf(MicrosoftAccount.class, IASStorage.ACCOUNTS.getFirst());
        assertEquals(account, loaded);
        assertEquals("PlayerOne", loaded.name());
        assertEquals(UUID.fromString("12345678-1234-4234-8234-123456789012"), loaded.uuid());
        assertTrue(loaded.unlockSilently());
    }

    @Test
    void loadDeduplicatesAccounts() {
        Path gameDir = this.tempDir.resolve("dedupe");
        IASStorage.ACCOUNTS.add(account("12345678-1234-4234-8234-123456789012", "PlayerOne"));
        IASStorage.ACCOUNTS.add(account("12345678-1234-4234-8234-123456789012", "PlayerOne"));
        IASStorage.save(gameDir);

        IASStorage.ACCOUNTS.clear();
        IASStorage.load(gameDir);
        assertEquals(1, IASStorage.ACCOUNTS.size());
    }

    @Test
    void loadCreatesMissingStorage() {
        Path gameDir = this.tempDir.resolve("fresh");
        IASStorage.load(gameDir);
        assertTrue(Files.isRegularFile(gameDir.resolve("_IAS_ACCOUNTS_DO_NOT_SEND_TO_ANYONE/.hidden/accounts_v1.do_not_send_to_anyone")));
        assertTrue(IASStorage.ACCOUNTS.isEmpty());
        assertFalse(IASStorage.gameDisclaimerShown);
    }

    @Test
    void storesGameDisclaimerFlag() {
        Path gameDir = this.tempDir.resolve("disclaimer");
        IASStorage.gameDisclaimerShown(gameDir);
        assertTrue(IASStorage.gameDisclaimerShown);

        IASStorage.gameDisclaimerShown = false;
        IASStorage.load(gameDir);
        assertTrue(IASStorage.gameDisclaimerShown);
    }

    @Test
    void configRoundTripsRenewSettings() {
        Path configDir = this.tempDir.resolve("config");
        IASStorageTestWriteJson(configDir, "{\"version\":3,\"renewTokens\":false,\"renewIntervalMinutes\":15}");

        IASConfig.load(configDir);
        assertFalse(IASConfig.renewTokens);
        assertEquals(15, IASConfig.renewIntervalMinutes);

        IASConfig.renewTokens = true;
        IASConfig.renewIntervalMinutes = 60;
        IASConfig.save(configDir);
        IASConfig.renewTokens = false;
        IASConfig.renewIntervalMinutes = 15;
        IASConfig.load(configDir);
        assertTrue(IASConfig.renewTokens);
        assertEquals(60, IASConfig.renewIntervalMinutes);
    }

    @Test
    void configClampsRenewInterval() throws Exception {
        Path configDir = this.tempDir.resolve("clamp");
        IASStorageTestWriteJson(configDir, "{\"version\":3,\"renewIntervalMinutes\":1}");
        IASConfig.load(configDir);
        assertEquals(IASConfig.MIN_RENEW_INTERVAL_MINUTES, IASConfig.renewIntervalMinutes);

        IASConfig.renewIntervalMinutes = 99_999;
        IASConfig.save(configDir);
        assertEquals(IASConfig.MAX_RENEW_INTERVAL_MINUTES, IASConfig.renewIntervalMinutes);

        IASStorageTestWriteJson(configDir, "{\"version\":3}");
        IASConfig.renewTokens = false;
        IASConfig.renewIntervalMinutes = 15;
        IASConfig.load(configDir);
        // Missing values keep the current (default) static values.
        assertEquals(15, IASConfig.renewIntervalMinutes);
    }

    private static void IASStorageTestWriteJson(Path dir, String json) {
        try {
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("ias.json"), json, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
