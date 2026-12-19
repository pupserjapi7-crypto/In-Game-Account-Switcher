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

package ru.vidtu.ias.utils;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link JwtUtils}.
 */
class JwtUtilsTest {
    /**
     * Creates an unsigned JWT with the given expiration timestamp. (in seconds)
     */
    private static String jwt(long exp) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoder.encodeToString(("{\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".signature";
    }

    @Test
    void unknownTokensHaveNoExpiration() {
        assertEquals(-1L, JwtUtils.expiresAt(null));
        assertEquals(-1L, JwtUtils.expiresAt(""));
        assertEquals(-1L, JwtUtils.expiresAt("not-a-jwt"));
        assertEquals(-1L, JwtUtils.expiresAt("a.b.c"));
        assertEquals(-1L, JwtUtils.expiresAt("a.!!!.c"));
        assertEquals(-1L, JwtUtils.expiresIn("a.b.c"));
        assertFalse(JwtUtils.isExpiring("a.b.c", Long.MAX_VALUE / 4L));
        assertFalse(JwtUtils.isExpiring(null, 60_000L));
    }

    @Test
    void readsExpirationAndMargin() {
        long exp = System.currentTimeMillis() / 1000L + 3600L;
        long at = JwtUtils.expiresAt(jwt(exp));
        assertEquals(exp * 1000L, at);
        assertTrue(JwtUtils.expiresIn(jwt(exp)) > 0L);
        assertFalse(JwtUtils.isExpiring(jwt(exp), 60_000L));
        assertTrue(JwtUtils.isExpiring(jwt(exp), 2L * 60L * 60L * 1000L));
    }

    @Test
    void detectsExpiredTokens() {
        long exp = System.currentTimeMillis() / 1000L - 60L;
        long at = JwtUtils.expiresAt(jwt(exp));
        assertTrue(at > 0L);
        assertTrue(at < System.currentTimeMillis());
        assertTrue(JwtUtils.isExpiring(jwt(exp), 0L));
        assertTrue(JwtUtils.isExpiring(jwt(exp), 60_000L));
    }

    @Test
    void rejectsOutOfRangeExpirations() {
        assertEquals(-1L, JwtUtils.expiresAt(jwt(0L)));
        assertEquals(-1L, JwtUtils.expiresAt(jwt(-5L)));
        assertEquals(-1L, JwtUtils.expiresAt(jwt(Long.MAX_VALUE)));
        assertEquals(-1L, JwtUtils.expiresAt(jwt(4_102_444_801L)));
        assertEquals(4_102_444_800_000L, JwtUtils.expiresAt(jwt(4_102_444_800L)));
        assertEquals(-1L, JwtUtils.expiresAt(jwtWithoutExp()));
    }

    private static String jwtWithoutExp() {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoder.encodeToString("{\"sub\":\"someone\"}".getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".signature";
    }
}
