/*
kv4p HT (see http://kv4p.com)
Copyright (C) 2026 Vance Vagell

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
package com.vagell.kv4pht.ui;

import android.app.Activity;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.vagell.kv4pht.R;
import com.vagell.kv4pht.crypto.LinkPairing;
import com.vagell.kv4pht.radio.RadioAudioService;

import java.util.function.Supplier;

/** The dialogs for pairing this phone with a radio over Bluetooth. */
final class LinkPairingDialogs {
    private final Activity activity;
    private final Supplier<RadioAudioService> service;
    private AlertDialog current;

    LinkPairingDialogs(Activity activity, Supplier<RadioAudioService> service) {
        this.activity = activity;
        this.service = service;
    }

    private void show(AlertDialog dialog) {
        dismiss();
        current = dialog;
        if (!activity.isFinishing()) {
            dialog.show();
        }
    }

    void dismiss() {
        if (current != null) {
            current.dismiss();
            current = null;
        }
    }

    /** A radio needs pairing before this phone can use it. */
    void offer(String reason) {
        show(new MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.link_pairing_title)
            .setMessage(reason + "\n\n" + activity.getString(R.string.link_pairing_offer))
            .setCancelable(false)
            .setPositiveButton(R.string.link_pairing_start, (d, w) -> withService(RadioAudioService::startLinkPairing))
            .setNegativeButton(android.R.string.cancel, (d, w) -> withService(RadioAudioService::declineLinkPairing))
            .create());
    }

    void started() {
        show(new MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.link_pairing_title)
            .setMessage(R.string.link_pairing_working)
            .setCancelable(false)
            .setNegativeButton(android.R.string.cancel, (d, w) -> withService(RadioAudioService::cancelLinkPairing))
            .create());
    }

    void colours(int[] colours, boolean needsButton, boolean buttonReminder) {
        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        content.setPadding(pad, dp(8), pad, 0);

        TextView text = new TextView(activity);
        int message = buttonReminder ? R.string.link_pairing_press_button
            : needsButton ? R.string.link_pairing_compare_button : R.string.link_pairing_compare;
        text.setText(message);
        content.addView(text);

        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.setPadding(0, dp(16), 0, dp(8));
        String[] names = activity.getResources().getStringArray(R.array.link_pairing_colour_names);
        StringBuilder spoken = new StringBuilder();
        for (int c : colours) {
            LinearLayout cell = new LinearLayout(activity);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER_HORIZONTAL);
            cell.setPadding(dp(6), 0, dp(6), 0);
            // The number is how many times the radio's built-in LED blinks for this step.
            TextView swatch = new TextView(activity);
            swatch.setText(String.valueOf(c + 1));
            swatch.setGravity(Gravity.CENTER);
            swatch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
            swatch.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            swatch.setTextColor(LinkPairing.isLightColour(c) ? 0xFF000000 : 0xFFFFFFFF);
            GradientDrawable shape = new GradientDrawable();
            shape.setShape(GradientDrawable.OVAL);
            shape.setColor(LinkPairing.COLOUR_ARGB[c]);
            shape.setStroke(dp(1), 0xFF888888);
            swatch.setBackground(shape);
            cell.addView(swatch, new LinearLayout.LayoutParams(dp(44), dp(44)));
            TextView label = new TextView(activity);
            label.setText(names[c]);
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            label.setGravity(Gravity.CENTER);
            cell.addView(label);
            row.addView(cell);
            spoken.append(activity.getResources().getQuantityString(
                R.plurals.link_pairing_step_spoken, c + 1, names[c], c + 1)).append("; ");
        }
        row.setContentDescription(spoken.toString());
        content.addView(row);

        show(new MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.link_pairing_title)
            .setView(content)
            .setCancelable(false)
            .setPositiveButton(R.string.link_pairing_match, (d, w) -> withService(RadioAudioService::confirmLinkPairing))
            .setNegativeButton(R.string.link_pairing_no_match, (d, w) -> {
                withService(RadioAudioService::cancelLinkPairing);
                finished(false, activity.getString(R.string.link_pairing_mismatch));
            })
            .create());
    }

    void finished(boolean paired, String message) {
        show(new MaterialAlertDialogBuilder(activity)
            .setTitle(paired ? R.string.link_pairing_done_title : R.string.link_pairing_title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .create());
    }

    private void withService(java.util.function.Consumer<RadioAudioService> action) {
        RadioAudioService s = service.get();
        if (s != null) {
            action.accept(s);
        }
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
