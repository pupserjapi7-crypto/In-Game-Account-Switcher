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

package ru.vidtu.ias.auth;

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.vidtu.ias.IAS;
import ru.vidtu.ias.account.Account;
import ru.vidtu.ias.account.MicrosoftAccount;
import ru.vidtu.ias.config.IASConfig;
import ru.vidtu.ias.config.IASStorage;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Background renewer for the Microsoft account tokens.
 * <p>
 * Periodically checks the stored accounts and renews the access tokens that are about to expire,
 * using the stored Microsoft refresh tokens. Accounts that are locked with a password Crypt are
 * skipped until they are unlocked by logging in during the current game session.
 * <p>
 * The renewer can be disabled and its interval can be changed via {@link IASConfig#renewTokens}
 * and {@link IASConfig#renewIntervalMinutes}.
 *
 * @author VidTu
 */
public final class TokenRenewer {
    /**
     * Delay before the first renewal pass after startup.
     */
    @NotNull
    public static final Duration INITIAL_DELAY = Duration.ofSeconds(10L);

    /**
     * Default delay between the renewal passes.
     */
    @NotNull
    public static final Duration CHECK_INTERVAL = Duration.ofMinutes(30L);

    /**
     * Logger for this class.
     */
    @NotNull
    private static final Logger LOGGER = LoggerFactory.getLogger("IAS/TokenRenewer");

    /**
     * Active scheduled task, if any.
     */
    private static volatile ScheduledFuture<?> task;

    /**
     * An instance of this class cannot be created.
     *
     * @throws AssertionError Always
     */
    @Contract(value = "-> fail", pure = true)
    private TokenRenewer() {
        throw new AssertionError("No instances.");
    }

    /**
     * Starts the background token renewer.
     */
    public static void start() {
        restart();
    }

    /**
     * Applies the current config and (re)schedules the background token renewer.
     * <p>
     * Stops the previous task, if any, and schedules a new one unless the renewer is disabled in the config.
     */
    public static void restart() {
        // Stop the previous task, if any. (e.g. on re-initialization or config change)
        stop();
        try {
            // Skip if disabled.
            if (!IASConfig.renewTokens) {
                LOGGER.info("IAS: Token renewer is disabled in the config.");
                return;
            }

            // Resolve the interval.
            Duration interval = Duration.ofMinutes(Math.max(IASConfig.MIN_RENEW_INTERVAL_MINUTES,
                    Math.min(IASConfig.MAX_RENEW_INTERVAL_MINUTES, IASConfig.renewIntervalMinutes)));

            // Schedule.
            ScheduledExecutorService executor = IAS.executor();
            task = executor.scheduleWithFixedDelay(TokenRenewer::tickSafe,
                    INITIAL_DELAY.toMillis(), interval.toMillis(), TimeUnit.MILLISECONDS);
            LOGGER.debug("IAS: Token renewer scheduled with interval of {}.", interval);
        } catch (Throwable t) {
            LOGGER.warn("IAS: Unable to schedule token renewer.", t);
        }
    }

    /**
     * Stops the background token renewer.
     */
    public static void stop() {
        ScheduledFuture<?> current = task;
        task = null;
        if (current == null) return;
        current.cancel(false);
        LOGGER.debug("IAS: Token renewer stopped.");
    }

    /**
     * Runs a single renewal pass, catching and logging all errors.
     */
    private static void tickSafe() {
        try {
            tick();
        } catch (Throwable t) {
            LOGGER.warn("IAS: Token renewal pass failed.", t);
        }
    }

    /**
     * Runs a single renewal pass over all stored accounts.
     */
    public static void tick() {
        // Skip if disabled. (e.g. the task was still running while the config changed)
        if (!IASConfig.renewTokens) return;

        // Snapshot the accounts to avoid concurrent modification issues with the main thread.
        List<Account> accounts;
        try {
            accounts = List.copyOf(IASStorage.ACCOUNTS);
        } catch (Throwable t) {
            LOGGER.debug("IAS: Skipping token renewal pass due to concurrent account list modification.");
            return;
        }

        // Process every Microsoft account.
        for (Account account : accounts) {
            if (!(account instanceof MicrosoftAccount microsoft)) continue;

            // Unlock the tokens, if possible without user interaction.
            if (!microsoft.unlockSilently()) continue;

            // Renew the tokens, if they are about to expire.
            if (!microsoft.shouldRenew()) continue;
            microsoft.renewIfNeeded().thenAcceptAsync(renewed -> {
                if (!renewed) return;
                try {
                    IAS.disclaimersStorage();
                    IAS.saveStorage();
                } catch (Throwable t) {
                    LOGGER.error("IAS: Unable to save storage after renewing tokens.", t);
                }
            }, IAS.executor()).exceptionally(t -> {
                LOGGER.warn("IAS: Token renewal failed for account {}: {}", microsoft.name(), String.valueOf(t));
                return null;
            });
        }
    }
}
