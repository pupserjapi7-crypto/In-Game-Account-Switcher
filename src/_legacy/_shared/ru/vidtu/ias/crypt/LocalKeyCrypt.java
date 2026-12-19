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

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.vidtu.ias.IAS;
import ru.vidtu.ias.utils.FilePermissions;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.EOFException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Objects;

/**
 * Crypt with a random local key stored outside the account storage folder.
 * <p>
 * The 256-bit AES key is kept in a separate key file ({@code config/ias-token.key} by default) with
 * owner-only permissions. Sharing or leaking the account storage folder alone does not expose the tokens,
 * and the key does not depend on the hardware. Deleting the key file makes the accounts encrypted
 * with this crypt unrecoverable.
 *
 * @author VidTu
 */
public final class LocalKeyCrypt implements Crypt {
    /**
     * Shared local key crypt that uses the key file in the IAS config directory.
     *
     * @apiNote Use {@link #equals(Object)} for comparison
     */
    @NotNull
    public static final LocalKeyCrypt INSTANCE = new LocalKeyCrypt(null);

    /**
     * Logger for this class.
     */
    @NotNull
    private static final Logger LOGGER = LoggerFactory.getLogger("IAS/LocalKeyCrypt");

    /**
     * Key size in bytes (AES-256).
     */
    private static final int KEY_SIZE = 32;

    /**
     * IV size in bytes.
     */
    private static final int IV_SIZE = 16;

    /**
     * Lock for key file loading and creation.
     */
    @NotNull
    private static final Object LOCK = new Object();

    /**
     * Custom key file, {@code null} to use the IAS config directory key file.
     */
    @Nullable
    private final Path keyFile;

    /**
     * Creates a new local key crypt.
     *
     * @param keyFile Custom key file, {@code null} to use the IAS config directory key file
     */
    @Contract(pure = true)
    public LocalKeyCrypt(@Nullable Path keyFile) {
        this.keyFile = keyFile;
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String type() {
        return "ias:localkey_crypt_v1";
    }

    @Contract(value = "-> null", pure = true)
    @Override
    @Nullable
    public Crypt migrate() {
        return null;
    }

    @Contract(value = "-> false", pure = true)
    @Override
    public boolean insecure() {
        return false;
    }

    @Contract(pure = true)
    @Override
    public byte @NotNull [] encrypt(byte @NotNull [] decrypted) {
        try {
            // Load the key and generate the IV.
            byte[] key = this.key();
            byte[] iv = new byte[IV_SIZE];
            new SecureRandom().nextBytes(iv);

            // Encrypt.
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            byte[] encrypted = cipher.doFinal(decrypted);

            // Prepend the IV.
            byte[] result = new byte[IV_SIZE + encrypted.length];
            System.arraycopy(iv, 0, result, 0, IV_SIZE);
            System.arraycopy(encrypted, 0, result, IV_SIZE, encrypted.length);
            return result;
        } catch (Throwable t) {
            // Rethrow.
            throw new RuntimeException("Unable to encrypt using LocalKeyCrypt.", t);
        }
    }

    @Contract(pure = true)
    @Override
    public byte @NotNull [] decrypt(byte @NotNull [] encrypted) {
        try {
            // Validate the input.
            if (encrypted.length < IV_SIZE) {
                throw new EOFException("Not enough IV bytes: " + encrypted.length);
            }

            // Load the key and decrypt.
            byte[] key = this.key();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, encrypted, 0, IV_SIZE));
            try {
                return cipher.doFinal(encrypted, IV_SIZE, encrypted.length - IV_SIZE);
            } catch (AEADBadTagException e) {
                // Probable case - wrong, missing or changed key.
                throw new FriendlyException("Unable to do AES final decrypt with the local key.", e, "ias.error.decrypt");
            }
        } catch (FriendlyException e) {
            // Rethrow friendly errors as-is.
            throw e;
        } catch (Throwable t) {
            // Rethrow.
            throw new RuntimeException("Unable to decrypt using LocalKeyCrypt.", t);
        }
    }

    /**
     * Loads the local key from the key file or generates a new key if the file doesn't exist.
     *
     * @return 32-byte AES key
     * @throws RuntimeException If unable to load or create the key
     */
    @Contract(pure = true)
    private byte @NotNull [] key() {
        synchronized (LOCK) {
            try {
                // Resolve the key file.
                Path file = this.keyFile != null ? this.keyFile : IAS.keyFile();

                // Read the existing key or create a new one. (Loop in case another process creates it concurrently)
                for (int attempt = 0; attempt < 3; attempt++) {
                    if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                            throw new FriendlyException("Local key path is not a regular file: " + file, "ias.error.decrypt");
                        }

                        // Tighten permissions on the existing key file. (best-effort)
                        FilePermissions.restrictOwnerOnly(file);

                        // Read and validate the existing key. Never overwrite a damaged key file.
                        byte[] existing = Files.readAllBytes(file);
                        if (existing.length != KEY_SIZE) {
                            // A zero-length file may be in the middle of being written by another process.
                            if (existing.length == 0 && attempt < 2) {
                                LOGGER.debug("IAS: Local key file {} is empty, retrying...", file);
                                try {
                                    Thread.sleep(100L);
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                    throw e;
                                }
                                continue;
                            }
                            LOGGER.error("IAS: Local key file {} has an invalid size ({} bytes). Refusing to overwrite it.", file, existing.length);
                            throw new FriendlyException("Local key file has an invalid size: " + existing.length, "ias.error.decrypt");
                        }
                        return existing;
                    }

                    // Create the key file with owner-only permissions and write the new key.
                    Path parent = file.toAbsolutePath().getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] generated = new byte[KEY_SIZE];
                    new SecureRandom().nextBytes(generated);
                    boolean created = false;
                    try {
                        if (parent != null && Files.getFileStore(parent).supportsFileAttributeView("posix")) {
                            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                        } else {
                            Files.createFile(file);
                            FilePermissions.restrictOwnerOnly(file);
                        }
                        created = true;
                        Files.write(file, generated, StandardOpenOption.WRITE,
                                StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.SYNC,
                                StandardOpenOption.DSYNC, LinkOption.NOFOLLOW_LINKS);
                        FilePermissions.restrictOwnerOnly(file);
                        LOGGER.info("IAS: Generated a new local encryption key at {}.", file);
                        return generated;
                    } catch (FileAlreadyExistsException e) {
                        // Another process created the key concurrently; read it on the next attempt.
                        LOGGER.debug("IAS: Local key file {} was created concurrently, reading it.", file);
                    } catch (Throwable t) {
                        // Remove the key file only if this attempt created it and never finished writing it.
                        if (created) {
                            try {
                                Files.deleteIfExists(file);
                            } catch (Throwable ignored) {
                                // Ignored
                            }
                        }
                        throw t;
                    }
                }
                throw new IllegalStateException("Unable to create local encryption key: " + file);
            } catch (FriendlyException e) {
                // Rethrow friendly errors as-is.
                throw e;
            } catch (Throwable t) {
                // Rethrow.
                throw new RuntimeException("Unable to load or create the local encryption key.", t);
            }
        }
    }

    @Contract(pure = true)
    @Override
    public boolean equals(@Nullable Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof LocalKeyCrypt that)) return false;
        return Objects.equals(this.keyFile, that.keyFile);
    }

    @Contract(pure = true)
    @Override
    public int hashCode() {
        return Objects.hashCode(this.keyFile);
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String toString() {
        return "LocalKeyCrypt{" +
                "keyFile=" + this.keyFile +
                '}';
    }
}
