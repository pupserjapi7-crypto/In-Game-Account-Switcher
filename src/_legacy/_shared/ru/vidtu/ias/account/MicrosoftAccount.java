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

package ru.vidtu.ias.account;

import com.google.errorprone.annotations.CheckReturnValue;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.vidtu.ias.IAS;
import ru.vidtu.ias.auth.LoginData;
import ru.vidtu.ias.auth.handlers.LoginHandler;
import ru.vidtu.ias.auth.microsoft.MSAuth;
import ru.vidtu.ias.auth.microsoft.fields.MCSession;
import ru.vidtu.ias.auth.microsoft.fields.MCProfile;
import ru.vidtu.ias.crypt.Crypt;
import ru.vidtu.ias.utils.Holder;
import ru.vidtu.ias.utils.JwtUtils;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInput;
import java.io.DataInputStream;
import java.io.DataOutput;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Encrypted Microsoft account instance.
 *
 * @author VidTu
 */
public final class MicrosoftAccount implements Account {
    /**
     * Initializing login.
     */
    @NotNull
    public static final String INITIALIZING = "ias.login.initializing";

    /**
     * Starting server.
     */
    @NotNull
    public static final String SERVER = "ias.login.server";

    /**
     * Link has been open in browser.
     */
    @NotNull
    public static final String BROWSER = "ias.login.link";

    /**
     * Link has been open in browser.
     */
    @NotNull
    public static final String CLIENT_BROWSER = "ias.login.linkClient";

    /**
     * Processing response.
     */
    @NotNull
    public static final String PROCESSING = "ias.login.processing";

    /**
     * Decrypting tokens.
     */
    @NotNull
    public static final String DECRYPTING = "ias.login.decrypting";

    /**
     * Encrypting tokens.
     */
    @NotNull
    public static final String ENCRYPTING = "ias.login.encrypting";

    /**
     * Creating services.
     */
    @NotNull
    public static final String SERVICES = "ias.login.services";

    /**
     * Converting Microsoft Authentication Code (MSAC) to Microsoft Access (MSA) and Microsoft Refresh (MSR) tokens.
     */
    @NotNull
    public static final String MSAC_TO_MSA_MSR = "ias.login.msacToMsaMsr";

    /**
     * Converting Microsoft Refresh (MSR) token to Microsoft Access (MSA) and Microsoft Refresh (MSR) tokens.
     */
    @NotNull
    public static final String MSR_TO_MSA_MSR = "ias.login.msrToMsaMsr";

    /**
     * Converting Microsoft Access (MSA) token to Xbox Live (XBL) token.
     */
    @NotNull
    public static final String MSA_TO_XBL = "ias.login.msaToXbl";

    /**
     * Converting Xbox Live (XBL) token to Xbox Secure Token Service (XSTS) token.
     */
    @NotNull
    public static final String XBL_TO_XSTS = "ias.login.xblToXsts";

    /**
     * Converting Xbox Secure Token Service (XSTS) token to Minecraft Access (MCA) token.
     */
    @NotNull
    public static final String XSTS_TO_MCA = "ias.login.xstsToMca";

    /**
     * Converting Minecraft Access (MCA) token to Minecraft Profile. (MCP)
     */
    @NotNull
    public static final String MCA_TO_MCP = "ias.login.mcaToMcp";

    /**
     * Finalizing login.
     */
    @NotNull
    public static final String FINALIZING = "ias.login.finalizing";

    /**
     * Renew the access token when it expires within this margin.
     */
    public static final long RENEW_MARGIN_MILLIS = 12L * 60L * 60L * 1000L;

    /**
     * Use the refresh token right away on login if the access token expires within this margin.
     */
    public static final long LOGIN_REFRESH_MARGIN_MILLIS = 5L * 60L * 1000L;

    /**
     * Delay before the next renewal attempt after a failure.
     */
    public static final long RENEW_RETRY_MILLIS = 30L * 60L * 1000L;

    /**
     * Logger for this class.
     */
    @NotNull
    public static final Logger LOGGER = LoggerFactory.getLogger("IAS/MicrosoftAccount");

    /**
     * Whether the account is insecurely stored.
     */
    private final boolean insecure;

    /**
     * Account UUID.
     */
    @NotNull
    private UUID uuid;

    /**
     * Account name.
     */
    @NotNull
    private String name;

    /**
     * Encrypted account data.
     */
    private byte @NotNull [] data;

    /**
     * Crypt used to decrypt the tokens during this session, {@code null} if not unlocked yet.
     */
    @Nullable
    private Crypt cachedCrypt;

    /**
     * Decrypted access token for this session, {@code null} if not unlocked yet.
     */
    @Nullable
    private volatile String cachedAccess;

    /**
     * Decrypted refresh token for this session, {@code null} if not unlocked yet.
     */
    @Nullable
    private volatile String cachedRefresh;

    /**
     * Whether the account is being renewed right now.
     */
    private final AtomicBoolean renewing = new AtomicBoolean(false);

    /**
     * Next allowed renewal attempt time, in epoch milliseconds.
     */
    private volatile long nextRenewAttempt;

    /**
     * Whether the account needs a new login, transient (not persisted).
     */
    private volatile boolean needsReauth;

    /**
     * Creates a new Microsoft account.
     *
     * @param insecure Whether the account is insecurely stored
     * @param uuid     Account UUID
     * @param name     Account name
     * @param data     Encrypted account data
     */
    @Contract(pure = true)
    public MicrosoftAccount(boolean insecure, @NotNull UUID uuid, @NotNull String name, byte @NotNull [] data) {
        this.insecure = insecure;
        this.uuid = uuid;
        this.name = name;
        this.data = data.clone();
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String type() {
        return "ias:microsoft_v1";
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String typeTipKey() {
        return "ias.accounts.tip.type.microsoft";
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public UUID uuid() {
        return this.uuid;
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String name() {
        return this.name;
    }

    @Contract(value = "-> true", pure = true)
    @Override
    public boolean canLogin() {
        // Online accounts should be loggable.
        return true;
    }

    @Contract(pure = true)
    @Override
    public boolean insecure() {
        return this.insecure;
    }

    @Contract(pure = true)
    @Override
    public boolean needsReauth() {
        return this.needsReauth;
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public UUID skin() {
        return this.uuid;
    }

    @Override
    public void login(@NotNull LoginHandler handler, Runnable onComplete) {
        try {
            // Skip if cancelled.
            if (handler.cancelled()) return;

            // Log it and display progress.
            LOGGER.info("IAS: Logging (Microsoft) as {}/{}", this.uuid, this.name);
            handler.stage(INITIALIZING);

            // Value holders.
            Holder<Crypt> crypt = new Holder<>();
            Holder<String> access = new Holder<>();
            Holder<String> refresh = new Holder<>();
            Holder<Boolean> recrypt = new Holder<>(false);

            // Read the crypt.
            CompletableFuture<Crypt> future;
            byte[] crypted;
            try (ByteArrayInputStream byteIn = new ByteArrayInputStream(this.data);
                 DataInputStream in = new DataInputStream(byteIn)) {
                // Read and process the crypt.
                future = Crypt.readType(in, handler::password);

                // Crypted data.
                crypted = in.readAllBytes();
            }

            // Decrypt.
            future.thenApplyAsync(value -> {
                // Skip if cancelled.
                if (value == null || handler.cancelled()) return null;

                // Log it and display progress.
                LOGGER.info("IAS: Decrypting tokens...");
                handler.stage(DECRYPTING);

                // Decrypt.
                byte[] data = value.decrypt(crypted);

                // Migrate and set the crypt.
                Crypt migrate = value.migrate();
                if (migrate != null) {
                    crypt.set(migrate);
                    recrypt.set(true);
                } else {
                    crypt.set(value);
                }

                // Continue.
                return data;
            }, IAS.executor()).thenApplyAsync(value -> {
                // Skip if cancelled.
                if (value == null || handler.cancelled()) return false;

                // Read the decrypted data into tokens.
                String[] tokens = decodeTokens(value);
                access.set(tokens[0]);
                refresh.set(tokens[1]);
                return true;
            }, IAS.executor()).thenComposeAsync(value -> {
                // Skip if cancelled.
                if (!value || handler.cancelled()) return CompletableFuture.completedFuture(null);

                // Remember the decrypted tokens so the background renewer can use them.
                this.remember(crypt.get(), access.get(), refresh.get());

                // Check if a proactive refresh is possible and required.
                String accessToken = access.get();
                String refreshToken = refresh.get();
                boolean canRefresh = !refreshToken.isEmpty();
                boolean refreshFirst = canRefresh && JwtUtils.isExpiring(accessToken, LOGIN_REFRESH_MARGIN_MILLIS);

                // Log it and display progress.
                LOGGER.info("IAS: Converting MCA to MCP... (stored{})", refreshFirst ? ", refreshing first" : "");
                handler.stage(MCA_TO_MCP);

                // Refresh the tokens right away, if the access token is (almost) expired.
                if (refreshFirst) {
                    recrypt.set(true);
                    return refreshTokens(handler, refreshToken, access, refresh);
                }

                // Convert MCA to MCP.
                return MSAuth.mcaToMcp(accessToken).exceptionallyComposeAsync(original -> {
                    // Skip if cancelled.
                    if (handler.cancelled()) return CompletableFuture.completedFuture(null);

                    // No refresh token to recover with.
                    if (!canRefresh) {
                        FriendlyException friendly = FriendlyException.friendlyInChain(original);
                        if (friendly != null && "ias.error.noProfile".equals(friendly.key())) throw friendly;
                        throw new FriendlyException("MCA is expired and no refresh token is stored.", original, "ias.error.tokenExpired");
                    }

                    // Log it and display progress.
                    LOGGER.warn("IAS: MCA is (probably) expired. Refreshing...");

                    // Require recrypting data.
                    recrypt.set(true);

                    // Refresh the tokens.
                    return refreshTokens(handler, refreshToken, access, refresh);
                }, IAS.executor());
            }, IAS.executor()).thenAcceptAsync(profile -> {
                // Skip if cancelled.
                if (profile == null || handler.cancelled()) return;

                // Re-encrypt if required.
                boolean saveStorage = false;
                if (recrypt.get()) {
                    // Log it and display progress.
                    LOGGER.info("IAS: Encrypting tokens...");
                    handler.stage(ENCRYPTING);

                    // Encrypt the tokens.
                    try {
                        this.data = encodeTokens(crypt.get(), access.get(), refresh.get());
                        saveStorage = true;
                    } catch (Throwable t) {
                        throw new RuntimeException("Unable to encrypt the tokens.", t);
                    }
                }

                // Authentication successful, refresh the profile.
                UUID uuid = profile.uuid();
                String name = profile.name();
                if (!this.uuid.equals(uuid) || !this.name.equals(name)) {
                    this.uuid = profile.uuid();
                    this.name = profile.name();
                    saveStorage = true;
                }

                // Remember the current tokens and crypt for the background renewer.
                this.remember(crypt.get(), access.get(), refresh.get());

                // The account is usable again.
                this.needsReauth = false;
                this.nextRenewAttempt = 0L;

                // Log it and display progress.
                LOGGER.info("IAS: Successful login as {}", profile);
                handler.stage(FINALIZING);

                // Create and return the data.
                LoginData login = new LoginData(this.name, this.uuid, access.get(), true);
                handler.success(login, saveStorage);

                // Run onComplete.
                if (onComplete != null) onComplete.run();
            }, IAS.executor()).exceptionallyAsync(t -> {
                // Mark the account as requiring a new login if the tokens can't be refreshed.
                if (isLoginReauthRequired(t)) {
                    this.needsReauth = true;
                    LOGGER.warn("IAS: Account {} ({}) needs a new login: the stored tokens can't be refreshed.", this.uuid, this.name);
                }

                // Handle error.
                handler.error(new RuntimeException("Unable to login as MS account", t));

                // Return null.
                return null;
            }, IAS.executor());
        } catch (Throwable t) {
            // Handle.
            handler.error(new RuntimeException("Unable to begin MS auth.", t));
        }
    }

    /**
     * Refreshes the tokens using the Microsoft Refresh (MSR) token and updates the value holders.
     *
     * @param handler       Login handler
     * @param refreshToken  Microsoft Refresh (MSR) token
     * @param access        Access token holder to update
     * @param refreshHolder Refresh token holder to update
     * @return Future that will complete with the refreshed profile, {@code null} if cancelled, or exceptionally
     */
    @NotNull
    private static CompletableFuture<MCProfile> refreshTokens(@NotNull LoginHandler handler, @NotNull String refreshToken,
                                                              @NotNull Holder<String> access, @NotNull Holder<String> refreshHolder) {
        // Log it and display progress.
        LOGGER.info("IAS: Converting MSR to MSA/MSR...");
        handler.stage(MSR_TO_MSA_MSR);

        // Refresh the tokens.
        return MSAuth.msrToMcs(refreshToken).thenApplyAsync(session -> {
            // Skip if cancelled.
            if (handler.cancelled()) return null;

            // Update the tokens.
            access.set(session.access());
            refreshHolder.set(session.refresh());

            // Return the profile.
            return session.profile();
        }, IAS.executor());
    }

    /**
     * Encodes and encrypts the tokens into the account storage format.
     *
     * @param crypt   Crypt to encrypt the tokens with
     * @param access  Minecraft access token
     * @param refresh Microsoft refresh token, may be empty
     * @return Encrypted account data
     * @throws RuntimeException If unable to encode or encrypt the tokens
     */
    @NotNull
    public static byte[] encodeTokens(@NotNull Crypt crypt, @NotNull String access, @NotNull String refresh) {
        // Write the tokens.
        byte[] unencrypted;
        try (ByteArrayOutputStream byteOut = new ByteArrayOutputStream(access.length() + refresh.length() + 4);
             DataOutputStream out = new DataOutputStream(byteOut)) {
            // Write the access token.
            out.writeUTF(access);

            // Write the refresh token.
            out.writeUTF(refresh);

            // Flush it.
            unencrypted = byteOut.toByteArray();
        } catch (Throwable t) {
            throw new RuntimeException("Unable to write the tokens.", t);
        }

        // Encrypt the tokens.
        try (ByteArrayOutputStream byteOut = new ByteArrayOutputStream(unencrypted.length + 32);
             DataOutputStream out = new DataOutputStream(byteOut)) {
            // Encrypt.
            byte[] encrypted = crypt.encrypt(unencrypted);

            // Write data.
            out.writeUTF(crypt.type());
            out.write(encrypted);

            // Flush it.
            return byteOut.toByteArray();
        } catch (Throwable t) {
            throw new RuntimeException("Unable to encrypt the tokens.", t);
        }
    }

    /**
     * Reads the decrypted tokens from the account storage format.
     *
     * @param decrypted Decrypted account data
     * @return Array of two elements: {@code [access, refresh]}
     * @throws RuntimeException If unable to read the tokens
     */
    @NotNull
    public static String[] decodeTokens(byte @NotNull [] decrypted) {
        try (ByteArrayInputStream byteIn = new ByteArrayInputStream(decrypted);
             DataInputStream in = new DataInputStream(byteIn)) {
            // Read the access token.
            String access = in.readUTF();

            // Read the refresh token.
            String refresh = in.readUTF();

            // Verify the buffer.
            int available = in.available();
            if (available != 0) {
                throw new IOException("Leftover: " + available);
            }

            // Return the tokens.
            return new String[]{access, refresh};
        } catch (Throwable t) {
            throw new RuntimeException("Unable to read the tokens.", t);
        }
    }

    /**
     * Creates a new account from the complete session (access token, refresh token and profile).
     * The returned account is already unlocked for the background token renewer.
     *
     * @param crypt   Crypt to encrypt the tokens with
     * @param session Session to create the account from
     * @return Created account
     * @throws RuntimeException If unable to encrypt the tokens
     */
    @NotNull
    public static MicrosoftAccount fromSession(@NotNull Crypt crypt, @NotNull MCSession session) {
        MCProfile profile = session.profile();
        byte[] data = encodeTokens(crypt, session.access(), session.refresh());
        MicrosoftAccount account = new MicrosoftAccount(crypt.insecure(), profile.uuid(), profile.name(), data);
        account.remember(crypt, session.access(), session.refresh());
        return account;
    }

    /**
     * Remembers the decrypted tokens and the crypt for the current session.
     *
     * @param crypt   Crypt used to encrypt the tokens
     * @param access  Access token
     * @param refresh Refresh token
     */
    private synchronized void remember(@NotNull Crypt crypt, @NotNull String access, @NotNull String refresh) {
        this.cachedCrypt = crypt;
        this.cachedAccess = access;
        this.cachedRefresh = refresh;
    }

    /**
     * Tries to decrypt the tokens without asking the user for anything.
     * <p>
     * Accounts protected by a password Crypt can't be unlocked this way and are skipped
     * until the user logs in with them during the current game session.
     *
     * @return {@code true} if the tokens are available for the background renewer
     */
    public boolean unlockSilently() {
        // Already unlocked.
        if (this.cachedAccess != null) return true;

        synchronized (this) {
            // Check again, just in case.
            if (this.cachedAccess != null) return true;
            try (ByteArrayInputStream byteIn = new ByteArrayInputStream(this.data);
                 DataInputStream in = new DataInputStream(byteIn)) {
                // Read the crypt. (will be null for PasswordCrypt)
                Crypt crypt = Crypt.readType(in, () -> CompletableFuture.completedFuture(null)).getNow(null);
                if (crypt == null) return false;

                // Decrypt and decode the tokens.
                byte[] crypted = in.readAllBytes();
                String[] tokens = decodeTokens(crypt.decrypt(crypted));

                // Remember for this session.
                this.cachedCrypt = crypt;
                this.cachedAccess = tokens[0];
                this.cachedRefresh = tokens[1];
                return true;
            } catch (Throwable t) {
                // Unable to unlock silently, it will be retried next time.
                LOGGER.debug("IAS: Unable to unlock account {} silently: {}", this.name, String.valueOf(t));
                return false;
            }
        }
    }

    /**
     * Checks whether the account tokens should be renewed right now.
     *
     * @return {@code true} if the tokens are unlocked, there is a refresh token and the access token is about to expire
     */
    public boolean shouldRenew() {
        if (this.needsReauth) return false;
        String access = this.cachedAccess;
        String refresh = this.cachedRefresh;
        if (access == null || refresh == null) return false;
        if (refresh.isEmpty()) {
            // No refresh token is stored; remember that a new login is needed once the access token expires.
            if (JwtUtils.isExpiring(access, 0L)) {
                this.needsReauth = true;
                LOGGER.warn("IAS: Account {} ({}) needs a new login: the access token has expired and no refresh token is stored.", this.uuid, this.name);
            }
            return false;
        }
        if (System.currentTimeMillis() < this.nextRenewAttempt) return false;
        return JwtUtils.isExpiring(access, RENEW_MARGIN_MILLIS);
    }

    /**
     * Checks whether the error is a definitive rejection of the stored refresh token (OAuth {@code invalid_grant}),
     * which means that the tokens can't be refreshed and a new login is required.
     *
     * @param error Error to check, may be {@code null}
     * @return {@code true} if the user has to paste fresh tokens or log in again
     */
    static boolean isReauthRequired(@Nullable Throwable error) {
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        return friendly != null && "ias.error.tokenRefreshExpired".equals(friendly.key());
    }

    /**
     * Checks whether a failed interactive login means that the account needs fresh tokens.
     *
     * @param error Error to check, may be {@code null}
     * @return {@code true} if the account should be marked as requiring a new login
     */
    private static boolean isLoginReauthRequired(@Nullable Throwable error) {
        FriendlyException friendly = FriendlyException.friendlyInChain(error);
        if (friendly == null) return false;
        String key = friendly.key();
        return "ias.error.tokenRefreshExpired".equals(key) || "ias.error.tokenRefresh".equals(key) ||
                "ias.error.tokenExpired".equals(key);
    }

    /**
     * Renews the tokens in the background, if they are about to expire.
     *
     * @return Future that will complete with {@code true} if the tokens were renewed and storage should be saved,
     * {@code false} if the renewal was not needed, skipped or failed
     */
    public CompletableFuture<Boolean> renewIfNeeded() {
        // Re-check the state.
        if (this.needsReauth) return CompletableFuture.completedFuture(false);
        if (System.currentTimeMillis() < this.nextRenewAttempt) return CompletableFuture.completedFuture(false);
        String access = this.cachedAccess;
        String refresh = this.cachedRefresh;
        Crypt crypt = this.cachedCrypt;
        if (access == null || refresh == null || refresh.isEmpty() || crypt == null) return CompletableFuture.completedFuture(false);
        if (!JwtUtils.isExpiring(access, RENEW_MARGIN_MILLIS)) return CompletableFuture.completedFuture(false);
        if (!this.renewing.compareAndSet(false, true)) return CompletableFuture.completedFuture(false);

        // Log it.
        LOGGER.info("IAS: Renewing tokens for account {} ({})...", this.uuid, this.name);

        // Refresh the tokens.
        return MSAuth.msrToMcs(refresh).handleAsync((session, error) -> {
            try {
                // Handle the failure.
                if (error != null) {
                    this.handleRenewFailure(error);
                    return false;
                }

                // Update the account data.
                synchronized (this) {
                    Crypt current = this.cachedCrypt;
                    if (current == null) current = crypt;
                    Crypt target = current.migrate() != null ? current.migrate() : current;
                    byte[] data = encodeTokens(target, session.access(), session.refresh());
                    MCProfile profile = session.profile();
                    this.data = data;
                    this.cachedCrypt = target;
                    this.cachedAccess = session.access();
                    this.cachedRefresh = session.refresh();
                    this.nextRenewAttempt = 0L;
                    this.needsReauth = false;
                    if (!this.uuid.equals(profile.uuid()) || !this.name.equals(profile.name())) {
                        this.uuid = profile.uuid();
                        this.name = profile.name();
                    }
                }

                // Log it.
                LOGGER.info("IAS: Renewed tokens for account {} ({}).", this.uuid, this.name);
                return true;
            } finally {
                this.renewing.set(false);
            }
        }, IAS.executor()).exceptionally(t -> {
            this.renewing.set(false);
            this.handleRenewFailure(t);
            return false;
        });
    }

    /**
     * Handles a failed background token renewal.
     * <p>
     * Marks the account as requiring a new login if the refresh token was rejected and stops further
     * attempts until the account is logged in again. Other errors are retried after {@link #RENEW_RETRY_MILLIS}.
     *
     * @param error Renewal error
     */
    private void handleRenewFailure(@Nullable Throwable error) {
        if (isReauthRequired(error)) {
            this.needsReauth = true;
            this.nextRenewAttempt = Long.MAX_VALUE;
            LOGGER.warn("IAS: Unable to renew tokens for account {} ({}): {}. A new login is required: open the account's 'Edit' -> 'Access Token' screen and paste fresh tokens.",
                    this.uuid, this.name, String.valueOf(error));
            return;
        }
        this.nextRenewAttempt = System.currentTimeMillis() + RENEW_RETRY_MILLIS;
        LOGGER.warn("IAS: Unable to renew tokens for account {}: {}", this.uuid, String.valueOf(error));
    }

    @Contract(value = "null -> false", pure = true)
    @Override
    public boolean equals(@Nullable Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof MicrosoftAccount that)) return false;
        return Objects.equals(this.uuid, that.uuid) && Objects.equals(this.name, that.name);
    }

    @Contract(pure = true)
    @Override
    public int hashCode() {
        int hash = 1;
        hash = 31 * hash + Objects.hashCode(this.uuid);
        hash = 31 * hash + Objects.hashCode(this.name);
        return hash;
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String toString() {
        return "MicrosoftAccount{" +
                "uuid=" + this.uuid +
                ", name='" + this.name + '\'' +
                ", data='[DATA]'" +
                '}';
    }

    @Override
    public void write(@NotNull DataOutput out) throws IOException {
        // Write the insecure.
        out.writeBoolean(this.insecure);

        // Write the UUID.
        out.writeLong(this.uuid.getMostSignificantBits());
        out.writeLong(this.uuid.getLeastSignificantBits());

        // Write the name.
        out.writeUTF(this.name);

        // Write the data.
        out.writeShort(this.data.length);
        out.write(this.data);
    }

    /**
     * Reads the account from the input.
     *
     * @param in Target input
     * @return Read account
     * @throws IOException On I/O error
     */
    @CheckReturnValue
    @NotNull
    public static MicrosoftAccount read(@NotNull DataInput in) throws IOException {
        // Read the insecure.
        boolean insecure = in.readBoolean();

        // Read the UUID.
        UUID uuid = new UUID(in.readLong(), in.readLong());

        // Read the name.
        String name = in.readUTF();

        // Read the data.
        int length = in.readUnsignedShort();
        byte[] data = new byte[length];
        in.readFully(data);

        // Create and return.
        return new MicrosoftAccount(insecure, uuid, name, data);
    }
}
