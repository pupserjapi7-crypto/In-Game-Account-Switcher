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
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 */

package ru.vidtu.ias.utils;

import com.google.gson.JsonObject;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Utilities for reading unverified JWT claims.
 * <p>
 * The data returned by this class is <b>NOT</b> trusted for security decisions.
 * It is only used to decide when a token should be refreshed proactively,
 * the actual validation is always performed by the remote server.
 *
 * @author VidTu
 */
public final class JwtUtils {
    /**
     * Maximum supported expiration timestamp (2100-01-01T00:00:00Z), in seconds.
     */
    private static final long MAX_EXPIRATION_SECONDS = 4_102_444_800L;

    /**
     * An instance of this class cannot be created.
     *
     * @throws AssertionError Always
     */
    @Contract(value = "-> fail", pure = true)
    private JwtUtils() {
        throw new AssertionError("No instances.");
    }

    /**
     * Gets the expiration timestamp of the JWT, without verifying the signature.
     *
     * @param token Target token, may be {@code null}
     * @return Expiration time in epoch milliseconds, or {@code -1} if not a JWT or no expiration present
     */
    @Contract(pure = true)
    public static long expiresAt(@Nullable String token) {
        try {
            // Skip if not a JWT-like token.
            if (token == null) return -1L;
            String[] parts = token.split("\\.", -1);
            if (parts.length < 2 || parts[1].isEmpty()) return -1L;

            // Decode the payload.
            byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
            JsonObject json = GSONUtils.GSON.fromJson(new String(decoded, StandardCharsets.UTF_8), JsonObject.class);
            if (json == null || !json.has("exp") || !json.get("exp").isJsonPrimitive()) return -1L;

            // Read the 'exp' claim.
            long exp = json.get("exp").getAsLong();
            if (exp <= 0L || exp > MAX_EXPIRATION_SECONDS) return -1L;
            return exp * 1000L;
        } catch (Throwable t) {
            // Not a JWT or malformed.
            return -1L;
        }
    }

    /**
     * Gets the remaining token lifetime, without verifying the signature.
     *
     * @param token Target token, may be {@code null}
     * @return Remaining lifetime in milliseconds, or {@code -1} if unknown
     */
    @Contract(pure = true)
    public static long expiresIn(@Nullable String token) {
        long at = expiresAt(token);
        return at < 0L ? -1L : at - System.currentTimeMillis();
    }

    /**
     * Checks whether the token is expired or will expire within the given margin.
     *
     * @param token        Target token, may be {@code null}
     * @param marginMillis Margin in milliseconds
     * @return {@code true} if the token has a known expiration and it is within the margin,
     * {@code false} if the token is still valid or the expiration is unknown
     */
    @Contract(pure = true)
    public static boolean isExpiring(@Nullable String token, long marginMillis) {
        long at = expiresAt(token);
        if (at < 0L) return false;
        return (at - System.currentTimeMillis()) <= marginMillis;
    }
}
