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

package ru.vidtu.ias.auth.microsoft;

import org.junit.jupiter.api.Test;
import ru.vidtu.ias.crypt.DummyCrypt;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for {@link MSTokenAuth}.
 */
class MSTokenAuthTest {
    private static String jwt(long exp) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoder.encodeToString(("{\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".signature";
    }

    @Test
    void cleansRawTokens() {
        assertArrayEquals(new String[]{"abc.def", "ghi"}, MSTokenAuth.parseTokens("Bearer abc.def", "  ghi  "));
        assertArrayEquals(new String[]{"abc.def", ""}, MSTokenAuth.parseTokens("\"abc.def\"", ""));
        assertArrayEquals(new String[]{"abcd", "efgh"}, MSTokenAuth.parseTokens("a b\nc\td", "e\r\nf g h"));
        assertArrayEquals(new String[]{"", ""}, MSTokenAuth.parseTokens("", "  "));
    }

    @Test
    void parsesJsonSnippets() {
        String json = "{\n  \"accessToken\": \"access123\",\n  \"refreshToken\": \"M.Crefresh\"\n}";
        assertArrayEquals(new String[]{"access123", "M.Crefresh"}, MSTokenAuth.parseTokens(json, ""));
        assertArrayEquals(new String[]{"access123", "M.Crefresh"}, MSTokenAuth.parseTokens("", json));
        assertArrayEquals(new String[]{"access123", "plain-refresh"}, MSTokenAuth.parseTokens(json, "plain-refresh"));
        String snakeCase = "{\"access_token\":\"acc\",\"refresh_token\":\"ref\"}";
        assertArrayEquals(new String[]{"acc", "ref"}, MSTokenAuth.parseTokens(snakeCase, ""));
        String emptyAccess = "{\"accessToken\":\"\",\"refreshToken\":\"ref\"}";
        assertArrayEquals(new String[]{"", "ref"}, MSTokenAuth.parseTokens(emptyAccess, ""));
    }

    @Test
    void rejectsTooLongTokens() {
        String tooLong = "a".repeat(16_385);
        FriendlyException error = assertThrows(FriendlyException.class, () -> MSTokenAuth.parseTokens(tooLong, ""));
        assertEquals("ias.error.tokenInvalid", error.key());
        MSTokenAuth.parseTokens("a".repeat(16_384), "");
    }

    @Test
    void createFailsWithoutTokens() {
        CompletionException error = assertThrows(CompletionException.class,
                () -> MSTokenAuth.create(DummyCrypt.INSTANCE, "", "").join());
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        assertNotNull(friendly);
        assertEquals("ias.token.missing", friendly.key());
    }

    @Test
    void createFailsForExpiredAccessWithoutRefresh() {
        String expired = jwt(System.currentTimeMillis() / 1000L - 60L);
        CompletionException error = assertThrows(CompletionException.class,
                () -> MSTokenAuth.create(DummyCrypt.INSTANCE, expired, "").join());
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        assertNotNull(friendly);
        assertEquals("ias.error.tokenExpired", friendly.key());
    }

    @Test
    void createFailsForTooLongAccessToken() {
        CompletionException error = assertThrows(CompletionException.class,
                () -> MSTokenAuth.create(DummyCrypt.INSTANCE, "x".repeat(20_000), "").join());
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        assertNotNull(friendly);
        assertEquals("ias.error.tokenInvalid", friendly.key());
    }
}
