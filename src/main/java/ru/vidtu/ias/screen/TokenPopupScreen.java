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

package ru.vidtu.ias.screen;

import net.minecraft.ChatFormatting;
//? if >=26.1 {
import net.minecraft.client.gui.GuiGraphicsExtractor;
//?} else
/*import net.minecraft.client.gui.GuiGraphics;*/
import net.minecraft.client.gui.components.MultiLineLabel;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;
import org.joml.Matrix3x2fStack;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.vidtu.ias.IAS;
import ru.vidtu.ias.account.Account;
import ru.vidtu.ias.auth.microsoft.MSTokenAuth;
import ru.vidtu.ias.config.IASConfig;
import ru.vidtu.ias.crypt.Crypt;
import ru.vidtu.ias.crypt.DummyCrypt;
import ru.vidtu.ias.crypt.HardwareCrypt;
import ru.vidtu.ias.crypt.LocalKeyCrypt;
import ru.vidtu.ias.crypt.PasswordCrypt;
import ru.vidtu.ias.platform.IStonecutter;
import ru.vidtu.ias.utils.exceptions.FriendlyException;

import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Access token popup screen.
 * <p>
 * Allows adding (or editing) an account using an existing Minecraft access token
 * and/or Microsoft refresh token, without the browser authentication flow.
 *
 * @author VidTu
 */
final class TokenPopupScreen extends Screen {
    /**
     * Logger for this class.
     */
    private static final Logger LOGGER = LoggerFactory.getLogger("IAS/TokenPopupScreen");

    /**
     * Crypt mode: Password Crypt.
     */
    private static final int CRYPT_PASSWORD = 0;

    /**
     * Crypt mode: Hardware Crypt.
     */
    private static final int CRYPT_HARDWARE = 1;

    /**
     * Crypt mode: No Crypt. (plain)
     */
    private static final int CRYPT_PLAIN = 2;

    /**
     * Crypt mode: Local Key Crypt.
     */
    private static final int CRYPT_LOCALKEY = 3;

    /**
     * Parent screen.
     */
    private final Screen parent;

    /**
     * Account handler.
     */
    private final Consumer<Account> handler;

    /**
     * Synchronization lock.
     */
    private final Object lock = new Object();

    /**
     * Current crypt mode, {@link #CRYPT_LOCALKEY} by default.
     */
    private int cryptMode = CRYPT_LOCALKEY;

    /**
     * Access token box.
     */
    private PopupBox access;

    /**
     * Refresh token box.
     */
    private PopupBox refresh;

    /**
     * Crypt password box, only added for the password crypt mode.
     */
    private PopupBox password;

    /**
     * Crypt mode button.
     */
    private PopupButton cryptButton;

    /**
     * Show/hide tokens button.
     */
    private PopupButton showButton;

    /**
     * Paste access token button.
     */
    private PopupButton pasteAccess;

    /**
     * Paste refresh token button.
     */
    private PopupButton pasteRefresh;

    /**
     * Whether the tokens are shown as plain text instead of being masked.
     */
    private boolean showTokens;

    /**
     * Add button.
     */
    private PopupButton done;

    /**
     * Current status text.
     */
    @SuppressWarnings("FieldAccessedSynchronizedAndUnsynchronized") // <- toString()
    private Component status = Component.translatable("ias.token.tip").withStyle(ChatFormatting.GRAY);

    /**
     * Baked status label.
     */
    @SuppressWarnings("FieldAccessedSynchronizedAndUnsynchronized") // <- toString()
    private MultiLineLabel label;

    /**
     * Whether the authentication is in progress.
     */
    private boolean busy;

    /**
     * Creates a new token popup screen.
     *
     * @param parent  Parent screen
     * @param handler Account handler
     */
    TokenPopupScreen(Screen parent, Consumer<Account> handler) {
        super(Component.translatable("ias.token"));
        this.parent = parent;
        this.handler = handler;
    }

    @Override
    protected void init() {
        // Bruh.
        assert this.minecraft != null;

        // Synchronize to prevent funny things.
        synchronized (this.lock) {
            // Unbake label.
            this.label = null;
        }

        // Init parent.
        if (this.parent != null) {
            //? if >=1.21.11 {
            this.parent.init(this.width, this.height);
            //?} else
            /*this.parent.init(this.minecraft, this.width, this.height);*/
        }

        // Layout.
        int fieldX = this.width / 2 - 110;
        int fieldWidth = 170;
        int pasteX = fieldX + fieldWidth + 4;
        int pasteWidth = 46;
        int centerY = this.height / 2;

        // Access token box.
        this.access = new PopupBox(this.font, fieldX, centerY - 76, fieldWidth, 20, this.access,
                Component.translatable("ias.token.access"), this::submit, false);
        this.access.setMaxLength(8192);
        this.access.setHint(Component.translatable("ias.token.access.hint").withStyle(ChatFormatting.DARK_GRAY));
        this.access.setResponder(value -> this.updateDone());
        //? if >=1.21.10 {
        this.access.addFormatter(this::maskToken);
        //?} else
        /*this.access.setFormatter(this::maskToken);*/
        this.addRenderableWidget(this.access);

        // Paste access token button.
        this.pasteAccess = new PopupButton(pasteX, centerY - 76, pasteWidth, 20, Component.translatable("ias.token.paste"), btn -> this.paste(this.access), Supplier::get);
        this.addRenderableWidget(this.pasteAccess);

        // Refresh token box.
        this.refresh = new PopupBox(this.font, fieldX, centerY - 38, fieldWidth, 20, this.refresh,
                Component.translatable("ias.token.refresh"), this::submit, false);
        this.refresh.setMaxLength(8192);
        this.refresh.setHint(Component.translatable("ias.token.refresh.hint").withStyle(ChatFormatting.DARK_GRAY));
        this.refresh.setResponder(value -> this.updateDone());
        //? if >=1.21.10 {
        this.refresh.addFormatter(this::maskToken);
        //?} else
        /*this.refresh.setFormatter(this::maskToken);*/
        this.addRenderableWidget(this.refresh);

        // Paste refresh token button.
        this.pasteRefresh = new PopupButton(pasteX, centerY - 38, pasteWidth, 20, Component.translatable("ias.token.paste"), btn -> this.paste(this.refresh), Supplier::get);
        this.addRenderableWidget(this.pasteRefresh);

        // Crypt mode button.
        this.cryptButton = new PopupButton(fieldX, centerY - 10, 154, 20, this.cryptLabel(), btn -> this.cycleCrypt(), Supplier::get);
        this.cryptButton.color(0.6F, 0.8F, 1.0F, true);
        this.addRenderableWidget(this.cryptButton);

        // Show/hide tokens button.
        this.showButton = new PopupButton(fieldX + 158, centerY - 10, 62, 20, this.showLabel(), btn -> this.toggleShow(), Supplier::get);
        this.addRenderableWidget(this.showButton);

        // Crypt password box, if the password crypt is selected.
        if (this.cryptMode == CRYPT_PASSWORD) {
            this.password = new PopupBox(this.font, fieldX, centerY + 24, fieldWidth, 20, this.password,
                    Component.translatable("ias.password"), this::submit, true);
            this.password.setMaxLength(64);
            this.password.setHint(Component.translatable("ias.password").withStyle(ChatFormatting.DARK_GRAY));
            //? if >=1.21.10 {
            this.password.addFormatter((s, i) -> IASConfig.passwordEchoing ? FormattedCharSequence.forward("*".repeat(s.length()), Style.EMPTY) : FormattedCharSequence.EMPTY);
            //?} else
            /*this.password.setFormatter((s, i) -> IASConfig.passwordEchoing ? FormattedCharSequence.forward("*".repeat(s.length()), Style.EMPTY) : FormattedCharSequence.EMPTY);*/
            this.password.setResponder(value -> this.updateDone());
            this.addRenderableWidget(this.password);
        } else {
            this.password = null;
        }

        // Add button.
        this.done = new PopupButton(this.width / 2 - 110, centerY + 84, 106, 20,
                Component.translatable("ias.token.add"), btn -> this.submit(), Supplier::get);
        this.addRenderableWidget(this.done);

        // Add cancel button.
        this.addRenderableWidget(new PopupButton(this.width / 2 + 4, centerY + 84, 106, 20,
                CommonComponents.GUI_CANCEL, btn -> this.onClose(), Supplier::get));

        // Update the inputs state.
        this.updateInputs();
    }

    /**
     * Gets the crypt mode label component.
     *
     * @return Crypt mode label
     */
    private Component cryptLabel() {
        String key = switch (this.cryptMode) {
            case CRYPT_PASSWORD -> "ias.microsoft.password";
            case CRYPT_PLAIN -> "ias.microsoft.plain";
            case CRYPT_LOCALKEY -> "ias.microsoft.localkey";
            default -> "ias.microsoft.hardware";
        };
        return Component.translatable("ias.token.crypt", Component.translatable(key));
    }

    /**
     * Gets the show/hide tokens button label component.
     *
     * @return Show/hide tokens button label
     */
    private Component showLabel() {
        return Component.translatable(this.showTokens ? "ias.token.hide" : "ias.token.show");
    }

    /**
     * Masks the token text, unless the user chose to show the tokens.
     *
     * @param text   Token text
     * @param offset Character offset
     * @return Formatted text to render
     */
    private FormattedCharSequence maskToken(String text, int offset) {
        if (this.showTokens) return FormattedCharSequence.forward(text, Style.EMPTY);
        return FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY);
    }

    /**
     * Toggles between masked and visible tokens and rebuilds the screen.
     */
    private void toggleShow() {
        // Bruh.
        if (this.minecraft == null) return;

        // Toggle and rebuild the UI.
        this.showTokens = !this.showTokens;
        //? if >=1.21.11 {
        this.init(this.width, this.height);
        //?} else
        /*this.init(this.minecraft, this.width, this.height);*/
    }

    /**
     * Pastes the clipboard contents into the given token box.
     *
     * @param box Target token box
     */
    private void paste(PopupBox box) {
        // Bruh.
        if (this.minecraft == null || this.busy || box == null) return;

        // Read the clipboard.
        String clipboard = this.minecraft.keyboardHandler.getClipboard();
        if (clipboard == null || clipboard.isBlank()) {
            this.setStatus(Component.translatable("ias.token.clipboardEmpty").withStyle(ChatFormatting.RED));
            return;
        }

        // Paste the value.
        box.setValue(clipboard);
    }

    /**
     * Cycles the crypt mode and rebuilds the screen.
     */
    private void cycleCrypt() {
        // Bruh.
        if (this.minecraft == null) return;

        // Cycle. (Local Key -> Password -> Hardware -> Plain -> Local Key)
        this.cryptMode = switch (this.cryptMode) {
            case CRYPT_LOCALKEY -> CRYPT_PASSWORD;
            case CRYPT_PASSWORD -> CRYPT_HARDWARE;
            case CRYPT_HARDWARE -> IASConfig.allowNoCrypt ? CRYPT_PLAIN : CRYPT_LOCALKEY;
            default -> CRYPT_LOCALKEY;
        };

        // Rebuild the UI.
        //? if >=1.21.11 {
        this.init(this.width, this.height);
        //?} else
        /*this.init(this.minecraft, this.width, this.height);*/
    }

    /**
     * Updates the inputs and the add button state.
     */
    private void updateInputs() {
        // Enable or disable the inputs.
        boolean enabled = !this.busy;
        if (this.access != null) {
            this.access.active = enabled;
            this.access.setEditable(enabled);
        }
        if (this.refresh != null) {
            this.refresh.active = enabled;
            this.refresh.setEditable(enabled);
        }
        if (this.password != null) {
            this.password.active = enabled;
            this.password.setEditable(enabled);
        }
        if (this.cryptButton != null) {
            this.cryptButton.active = enabled;
        }
        if (this.showButton != null) {
            this.showButton.active = enabled;
        }
        if (this.pasteAccess != null) {
            this.pasteAccess.active = enabled;
        }
        if (this.pasteRefresh != null) {
            this.pasteRefresh.active = enabled;
        }

        // Update the add button.
        this.updateDone();
    }

    /**
     * Updates the add button state.
     */
    private void updateDone() {
        if (this.done == null) return;

        // Check if the input looks complete.
        boolean filled = this.access != null && this.refresh != null &&
                (!this.access.getValue().isBlank() || !this.refresh.getValue().isBlank());
        boolean passwordOk = this.cryptMode != CRYPT_PASSWORD || (this.password != null && !this.password.getValue().isBlank());
        boolean active = !this.busy && filled && passwordOk;
        this.done.active = active;
        this.done.color(0.5F, active ? 1.0F : 0.5F, 0.5F, false);
    }

    /**
     * Updates the status text.
     *
     * @param component New status text
     */
    private void setStatus(Component component) {
        synchronized (this.lock) {
            this.status = component;
            this.label = null;
        }
    }

    /**
     * Starts the token authentication.
     */
    private void submit() {
        // Bruh.
        assert this.minecraft != null;

        // Skip if already busy or invalid.
        if (this.busy || this.access == null || this.refresh == null) return;
        String accessValue = this.access.getValue();
        String refreshValue = this.refresh.getValue();
        if (accessValue.isBlank() && refreshValue.isBlank()) {
            this.setStatus(Component.translatable("ias.token.missing").withStyle(ChatFormatting.RED));
            return;
        }

        // Create the crypt.
        Crypt crypt;
        if (this.cryptMode == CRYPT_PASSWORD) {
            String passwordValue = this.password != null ? this.password.getValue() : "";
            if (passwordValue.isBlank()) {
                this.setStatus(Component.translatable("ias.token.passwordMissing").withStyle(ChatFormatting.RED));
                return;
            }
            crypt = new PasswordCrypt(passwordValue);
        } else if (this.cryptMode == CRYPT_PLAIN) {
            crypt = DummyCrypt.INSTANCE;
        } else if (this.cryptMode == CRYPT_LOCALKEY) {
            crypt = LocalKeyCrypt.INSTANCE;
        } else {
            crypt = HardwareCrypt.INSTANCE_V2;
        }

        // Lock the UI.
        this.busy = true;
        this.updateInputs();
        this.setStatus(Component.translatable("ias.token.checking").withStyle(ChatFormatting.YELLOW));

        // Authenticate off-thread.
        MSTokenAuth.create(crypt, accessValue, refreshValue).whenCompleteAsync((account, error) -> {
            this.minecraft.execute(() -> {
                // Skip if the screen is no longer displayed.
                if (this != this.currentScreen()) return;

                // Handle error.
                if (error != null) {
                    LOGGER.warn("IAS: Unable to add account from token: {}", String.valueOf(error));
                    this.busy = false;
                    this.updateInputs();
                    FriendlyException friendly = FriendlyException.friendlyInChain(error);
                    String key = friendly != null ? friendly.key() : "ias.error";
                    this.setStatus(Component.translatable(key).withStyle(ChatFormatting.RED));
                    return;
                }

                // Success.
                LOGGER.info("IAS: Added account from token: {}", account);
                this.handler.accept(account);
            });
        }, IAS.executor());
    }

    @Override
    public void onClose() {
        // Bruh.
        assert this.minecraft != null;

        // Close to parent.
        //$ set_screen 'this.minecraft' 'this.parent'
        this.minecraft.gui.setScreen(this.parent);
    }

    @SuppressWarnings("NonPrivateFieldAccessedInSynchronizedContext") // <- Supertype.
    @Override
    //? if >=26.4 {
    public void extractRenderState(GuiGraphicsExtractor graphics) {
    //?} elif >=26.1 {
    /*public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float delta) {
    *///?} else
    /*public void render(GuiGraphics graphics, int mouseX, int mouseY, float delta) {*/
        // Bruh.
        assert this.minecraft != null;
        Matrix3x2fStack pose = graphics.pose();

        // Render background and widgets.
        //? if >=26.4 {
        super.extractRenderState(graphics);
        //?} elif >=26.1 {
        /*super.extractRenderState(graphics, mouseX, mouseY, delta);
        *///?} else
        /*super.render(graphics, mouseX, mouseY, delta);*/

        // Render the title.
        pose.pushMatrix();
        pose.scale(2.0F, 2.0F);
        //? if >=26.1 {
        graphics.centeredText(this.font, this.title, this.width / 4, this.height / 4 - 111 / 2, 0xFF_FF_FF_FF);
        //?} else
        /*graphics.drawCenteredString(this.font, this.title, this.width / 4, this.height / 4 - 111 / 2, 0xFF_FF_FF_FF);*/
        pose.popMatrix();

        // Render the field labels.
        int centerX = this.width / 2;
        int centerY = this.height / 2;
        //? if >=26.1 {
        graphics.centeredText(this.font, Component.translatable("ias.token.access"), centerX, centerY - 86, 0xFF_FF_FF_FF);
        graphics.centeredText(this.font, Component.translatable("ias.token.refresh"), centerX, centerY - 48, 0xFF_FF_FF_FF);
        if (this.password != null) {
            graphics.centeredText(this.font, Component.translatable("ias.password"), centerX, centerY + 14, 0xFF_FF_FF_FF);
        }
        //?} else {
        /*graphics.drawCenteredString(this.font, Component.translatable("ias.token.access"), centerX, centerY - 86, 0xFF_FF_FF_FF);
        graphics.drawCenteredString(this.font, Component.translatable("ias.token.refresh"), centerX, centerY - 48, 0xFF_FF_FF_FF);
        if (this.password != null) {
            graphics.drawCenteredString(this.font, Component.translatable("ias.password"), centerX, centerY + 14, 0xFF_FF_FF_FF);
        }
        *///?}

        // Render the status label.
        synchronized (this.lock) {
            // Bake the label, if needed.
            if (this.label == null) {
                Component component = Objects.requireNonNullElse(this.status, Component.empty());
                this.label = MultiLineLabel.create(this.font, component, 230);
            }

            // Render.
            IStonecutter.renderMultilineLabelCentered(this.label, graphics, centerX, centerY + 48);
        }
    }

    @Override
    //? if >=26.4 {
    public void extractBackground(GuiGraphicsExtractor graphics) {
    //?} elif >=26.1 {
    /*public void extractBackground(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float delta) {
    *///?} else
    /*public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float delta) {*/
        // Bruh.
        assert this.minecraft != null;

        // Render transparent background if parent exists.
        if (this.parent != null) {
            // Render gradient.
            //? if >=26.4 {
            graphics.extractWithoutMouse(() -> this.parent.extractRenderStateWithTooltipAndSubtitles(graphics));
            //?} elif >=26.1 {
            /*this.parent.extractRenderStateWithTooltipAndSubtitles(graphics, 0, 0, delta);
            *///?} elif >= 1.21.10 {
            /*this.parent.renderWithTooltipAndSubtitles(graphics, 0, 0, delta);
            *///?} else
            /*this.parent.renderWithTooltip(graphics, 0, 0, delta);*/
            graphics.nextStratum();
            graphics.fill(0, 0, this.width, this.height, 0x80_00_00_00);
        } else {
            //? if >=26.4 {
            super.extractBackground(graphics);
            //? } elif >=26.1 {
            /*super.extractBackground(graphics, mouseX, mouseY, delta);
            *///?} else
            /*super.renderBackground(graphics, mouseX, mouseY, delta);*/
        }

        // Render "form".
        int centerX = this.width / 2;
        int centerY = this.height / 2;
        graphics.fill(centerX - 125, centerY - 112, centerX + 125, centerY + 112, 0xF8_20_20_30);
        graphics.fill(centerX - 124, centerY - 113, centerX + 124, centerY - 112, 0xF8_20_20_30);
        graphics.fill(centerX - 124, centerY + 112, centerX + 124, centerY + 113, 0xF8_20_20_30);
    }

    @Override
    public String toString() {
        return "TokenPopupScreen{" +
                "cryptMode=" + this.cryptMode +
                ", busy=" + this.busy +
                ", status=" + this.status +
                '}';
    }

    private Screen currentScreen() {
        //? if >=26.2 {
        return this.minecraft.gui.screen();
        //?} else {
        /*return this.minecraft.screen;
        *///?}
    }
}
