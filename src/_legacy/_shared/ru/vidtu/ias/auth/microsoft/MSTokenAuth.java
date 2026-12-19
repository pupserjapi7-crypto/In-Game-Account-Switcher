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

package ru.vidtu.ias.auth.microsoft;

import com.google.errorprone.annotations.CheckReturnValue;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import ru.vidtu.ias.IAS;
import ru.vidtu.ias.account.MicrosoftAccount;
import ru.vidtu.ias.auth.microsoft.fields.MCSession;
import ru.vidtu.ias.crypt.Crypt;
import ru.vidtu.ias.utils.GSONUtils;
import ru.vidtu.ias.utils.JwtUtils;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.util.concurrent.CompletableFuture;

/**
 * Authentication using an existing Minecraft access token and/or Microsoft refresh token.
 * <p>
 * This allows adding an account without going through the browser authentication flow.
 * A refresh token is optional, but without it the account can't be renewed automatically
 * once the access token expires.
 *
 * @author VidTu
 */
public final class MSTokenAuth {
    /**
     * How long before the access token expiration the refresh token should be used instead of the access token.
     */
    public static final long REFRESH_MARGIN_MILLIS = 60_000L;

    /**
     * Maximum accepted token length (in characters).
     */
    private static final int MAX_TOKEN_LENGTH = 16_384;

    /**
     * An instance of this class cannot be created.
     *
     * @throws AssertionError Always
     */
    @Contract(value = "-> fail", pure = true)
    private MSTokenAuth() {
        throw new AssertionError("No instances.");
    }

    /**
     * Creates a new encrypted Microsoft account from the given tokens.
     * <p>
     * The access token is validated against the Minecraft services (and used if valid).
     * If the access token is missing, expired or rejected, the refresh token is used
     * to obtain a fresh session. The returned account is already unlocked for the
     * token renewer until the game is closed.
     *
     * @param crypt        Crypt method to encrypt the tokens with
     * @param accessInput  Minecraft access token, may be blank if refresh token is provided; a JSON snippet is also accepted
     * @param refreshInput Microsoft refresh token, may be blank; a JSON snippet is also accepted
     * @return Future that will complete with the created account or exceptionally (with {@link FriendlyException} where possible)
     */
    @CheckReturnValue
    @NotNull
    public static CompletableFuture<MicrosoftAccount> create(@NotNull Crypt crypt, @NotNull String accessInput, @NotNull String refreshInput) {
        try {
            // Parse the tokens.
            String[] tokens = parseTokens(accessInput, refreshInput);
            String access = tokens[0];
            String refresh = tokens[1];

            // Both tokens are missing.
            if (access.isEmpty() && refresh.isEmpty()) {
                throw new FriendlyException("Both access and refresh tokens are empty.", "ias.token.missing");
            }

            // Determine the authentication path.
            CompletableFuture<MCSession> session;
            if (!access.isEmpty() && !JwtUtils.isExpiring(access, REFRESH_MARGIN_MILLIS)) {
                // Access token looks valid, try it directly.
                session = MSAuth.mcaToMcp(access).thenApplyAsync(profile -> new MCSession(access, refresh, profile), IAS.executor())
                        .exceptionallyComposeAsync(original -> {
                            // No refresh token to recover with.
                            if (refresh.isEmpty()) {
                                FriendlyException friendly = FriendlyException.friendlyInChain(original);
                                String key = friendly != null && "ias.error.noProfile".equals(friendly.key())
                                        ? "ias.error.noProfile" : "ias.error.token";
                                throw new FriendlyException("Access token rejected and no refresh token provided.", original, key);
                            }

                            // Access token was rejected, use the refresh token.
                            return MSAuth.msrToMcs(refresh);
                        }, IAS.executor());
            } else if (!refresh.isEmpty()) {
                // Access token is missing or expired, use the refresh token.
                session = MSAuth.msrToMcs(refresh);
            } else {
                // Access token is expired and there is nothing to refresh it with.
                throw new FriendlyException("Access token expired and no refresh token provided.", "ias.error.tokenExpired");
            }

            // Encrypt and create the account.
            return session.thenApplyAsync(ms -> MicrosoftAccount.fromSession(crypt, ms), IAS.executor());
        } catch (Throwable t) {
            return CompletableFuture.failedFuture(t);
        }
    }

    /**
     * Parses and validates the user-provided tokens.
     *
     * @param accessInput  Raw access token input
     * @param refreshInput Raw refresh token input
     * @return Array of two elements: {@code [access, refresh]}, empty string if token is not provided
     * @throws FriendlyException If a token contains invalid data
     */
    @CheckReturnValue
    @NotNull
    public static String[] parseTokens(@NotNull String accessInput, @NotNull String refreshInput) {
        // Clean the raw values.
        String access = cleanToken(accessInput);
        String refresh = cleanToken(refreshInput);
        String accessFromJson = null;
        String refreshFromJson = null;

        // Allow pasting a JSON snippet with the tokens into either field.
        if (access.startsWith("{")) {
            JsonObject json = parseJsonObject(access);
            if (json != null) {
                accessFromJson = firstString(json, "accessToken", "access_token", "access");
                refreshFromJson = firstString(json, "refreshToken", "refresh_token", "refresh");
                access = "";
            }
        }
        if (refresh.startsWith("{")) {
            JsonObject json = parseJsonObject(refresh);
            if (json != null) {
                if (accessFromJson == null) {
                    accessFromJson = firstString(json, "accessToken", "access_token", "access");
                }
                if (refreshFromJson == null) {
                    refreshFromJson = firstString(json, "refreshToken", "refresh_token", "refresh");
                }
                refresh = "";
            }
        }
        if (access.isEmpty() && accessFromJson != null) {
            access = cleanToken(accessFromJson);
        }
        if (refresh.isEmpty() && refreshFromJson != null) {
            refresh = cleanToken(refreshFromJson);
        }

        // Validate.
        validateToken(access, "access");
        validateToken(refresh, "refresh");
        return new String[]{access, refresh};
    }

    /**
     * Cleans the raw token: strips whitespace, quotes and the 'Bearer ' prefix.
     *
     * @param raw Raw token
     * @return Cleaned token
     */
    @Contract(pure = true)
    @NotNull
    private static String cleanToken(@Nullable String raw) {
        if (raw == null) return "";
        String value = raw.strip();
        if (value.regionMatches(true, 0, "Bearer ", 0, 7)) {
            value = value.substring(7).strip();
        }
        if (value.length() >= 2) {
            char first = value.charAt(0);
            char last = value.charAt(value.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                value = value.substring(1, value.length() - 1).strip();
            }
        }
        // Tokens never contain whitespace, so remove it (helps with line-wrapped tokens).
        StringBuilder builder = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isWhitespace(c)) continue;
            builder.append(c);
        }
        return builder.toString();
    }

    /**
     * Validates the cleaned token. Never includes the token contents in the error.
     *
     * @param token Target token, empty string if not provided
     * @param kind  Token kind for internal messages
     * @throws FriendlyException If the token is too long or contains invalid characters
     */
    private static void validateToken(@NotNull String token, @NotNull String kind) {
        if (token.isEmpty()) return;
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new FriendlyException("Token '" + kind + "' is too long: " + token.length(), "ias.error.tokenInvalid");
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < 0x21 || c == 0x7F) {
                throw new FriendlyException("Token '" + kind + "' contains invalid characters at " + i, "ias.error.tokenInvalid");
            }
        }
    }

    /**
     * Tries to parse the value as a JSON object.
     *
     * @param value Target value
     * @return Parsed object, {@code null} if not a valid JSON object
     */
    @Contract(pure = true)
    @Nullable
    private static JsonObject parseJsonObject(@NotNull String value) {
        try {
            JsonElement element = GSONUtils.GSON.fromJson(value, JsonElement.class);
            if (element == null || !element.isJsonObject()) return null;
            return element.getAsJsonObject();
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Gets the first string value from the JSON object by any of the given keys.
     *
     * @param json Target object
     * @param keys Target keys
     * @return Found string, {@code null} if none
     */
    @Contract(pure = true)
    @Nullable
    private static String firstString(@NotNull JsonObject json, @NotNull String @NotNull ... keys) {
        for (String key : keys) {
            try {
                JsonElement element = json.get(key);
                if (element == null || !element.isJsonPrimitive()) continue;
                if (!element.getAsJsonPrimitive().isString()) continue;
                String value = element.getAsString();
                if (!value.isBlank()) return value;
            } catch (Throwable ignored) {
                // Try the next key.
            }
        }
        return null;
    }
}
