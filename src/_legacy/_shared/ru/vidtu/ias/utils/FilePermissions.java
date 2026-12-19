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

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;

/**
 * Utilities for restricting local file access to the current user.
 * <p>
 * All operations are best-effort: filesystems that don't support POSIX permissions or ACLs are silently ignored.
 *
 * @author VidTu
 */
public final class FilePermissions {
    /**
     * Logger for this class.
     */
    @NotNull
    private static final Logger LOGGER = LoggerFactory.getLogger("IAS/FilePermissions");

    /**
     * An instance of this class cannot be created.
     *
     * @throws AssertionError Always
     */
    @Contract(value = "-> fail", pure = true)
    private FilePermissions() {
        throw new AssertionError("No instances.");
    }

    /**
     * Restricts access to the given file or directory to the current user only.
     * <p>
     * On POSIX filesystems the mode is set to {@code rw-------} for files and {@code rwx------} for directories.
     * On filesystems with ACL support (Windows) the ACL is replaced with a single entry that grants the owner
     * full control. Errors are logged into debug and ignored.
     *
     * @param path Target file or directory
     */
    public static void restrictOwnerOnly(@NotNull Path path) {
        // POSIX permissions.
        try {
            if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(path, Files.isDirectory(path)
                        ? PosixFilePermissions.fromString("rwx------")
                        : PosixFilePermissions.fromString("rw-------"));
            }
        } catch (Throwable t) {
            LOGGER.debug("IAS: Unable to set POSIX permissions for {}: {}", path, String.valueOf(t));
        }

        // Windows ACL.
        try {
            AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
            if (view != null) {
                UserPrincipal owner = view.getOwner();
                AclEntry entry = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                view.setAcl(List.of(entry));
            }
        } catch (Throwable t) {
            LOGGER.debug("IAS: Unable to set ACL permissions for {}: {}", path, String.valueOf(t));
        }
    }
}
