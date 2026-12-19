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

package ru.vidtu.ias.auth.microsoft.fields;

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import ru.vidtu.ias.auth.microsoft.MSAuth;

/**
 * A complete Minecraft session: Minecraft access token, Microsoft refresh token and the profile.
 *
 * @param access  Minecraft Access (MCA) token, suitable for {@link ru.vidtu.ias.auth.LoginData#token()}
 * @param refresh Microsoft Refresh (MSR) token, can be empty if not available
 * @param profile Minecraft profile the session belongs to
 * @author VidTu
 * @see MSAuth#msrToMcs(String)
 */
public record MCSession(@NotNull String access, @NotNull String refresh, @NotNull MCProfile profile) {
    /**
     * Whether this session has a refresh token and can be renewed when the access token expires.
     *
     * @return Whether the session is renewable
     */
    @Contract(pure = true)
    public boolean renewable() {
        return !this.refresh.isEmpty();
    }

    @Contract(pure = true)
    @Override
    @NotNull
    public String toString() {
        return "MCSession{" +
                "access=[TOKEN]" +
                ", refresh=" + (this.refresh.isEmpty() ? "[NONE]" : "[TOKEN]") +
                ", profile=" + this.profile +
                '}';
    }
}
