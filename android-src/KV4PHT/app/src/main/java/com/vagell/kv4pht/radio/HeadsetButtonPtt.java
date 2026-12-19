package com.vagell.kv4pht.radio;

import android.content.Context;
import android.content.Intent;
import android.media.session.MediaSession;
import android.media.session.PlaybackState;
import android.os.Handler;
import android.os.SystemClock;
import android.util.Log;
import android.view.KeyEvent;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Lets the play/pause (call) button on a Bluetooth or wired headset act as a PTT toggle.
 *
 * <p>Headset buttons reach apps as media button events through a {@link MediaSession}. Most
 * Bluetooth headsets send the press and release together when the button is let go, so a
 * hold-to-talk gesture can't be detected reliably. Each press therefore toggles transmit: press
 * once to start transmitting, press again to stop. The service's runaway TX timer still applies.
 */
public class HeadsetButtonPtt {

    private static final String TAG = HeadsetButtonPtt.class.getSimpleName();
    private static final String SESSION_TAG = "kv4p-headset-ptt";

    /** Presses closer together than this are treated as one (some headsets double-send). */
    static final long DEBOUNCE_MS = 400;

    /** Called on the handler's thread each time the headset button is pressed. */
    public interface Listener {
        void onHeadsetPttToggle();
    }

    private final Context context;
    private final Handler handler;
    private final Listener listener;
    @Nullable private MediaSession session;
    private long lastToggleAt = -DEBOUNCE_MS;

    public HeadsetButtonPtt(@NonNull Context context, @NonNull Handler handler,
            @NonNull Listener listener) {
        // Don't call getApplicationContext() here: a Service builds this in a field initializer,
        // before its base context is attached.
        this.context = context;
        this.handler = handler;
        this.listener = listener;
    }

    /** Key codes that headsets send for their main (play/pause or call) button. */
    static boolean isPttKey(int keyCode) {
        switch (keyCode) {
            case KeyEvent.KEYCODE_HEADSETHOOK:
            case KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE:
            case KeyEvent.KEYCODE_MEDIA_PLAY:
            case KeyEvent.KEYCODE_MEDIA_PAUSE:
                return true;
            default:
                return false;
        }
    }

    /**
     * Returns true if this event should toggle PTT. Only the first key-down of a press counts;
     * key-ups, auto-repeats and presses inside the debounce window are swallowed.
     */
    boolean shouldToggle(int keyCode, int action, int repeatCount, long nowMs) {
        if (!isPttKey(keyCode) || action != KeyEvent.ACTION_DOWN || repeatCount != 0) {
            return false;
        }
        if (nowMs - lastToggleAt < DEBOUNCE_MS) {
            return false;
        }
        lastToggleAt = nowMs;
        return true;
    }

    public synchronized void setEnabled(boolean enabled) {
        if (enabled) {
            enable();
        } else {
            release();
        }
    }

    public synchronized boolean isEnabled() {
        return session != null;
    }

    private void enable() {
        if (session != null) {
            return;
        }
        MediaSession newSession = new MediaSession(context.getApplicationContext(), SESSION_TAG);
        newSession.setCallback(new MediaSession.Callback() {
            @Override
            public boolean onMediaButtonEvent(@NonNull Intent mediaButtonIntent) {
                KeyEvent event = mediaButtonIntent.getParcelableExtra(Intent.EXTRA_KEY_EVENT);
                if (event == null || !isPttKey(event.getKeyCode())) {
                    return super.onMediaButtonEvent(mediaButtonIntent);
                }
                if (shouldToggle(event.getKeyCode(), event.getAction(), event.getRepeatCount(),
                        SystemClock.uptimeMillis())) {
                    Log.i(TAG, "Headset button pressed; toggling PTT");
                    listener.onHeadsetPttToggle();
                }
                return true; // Consume every press/release so music apps don't react.
            }
        }, handler);
        // Media buttons go to the active session that is (or was last) playing. Report a
        // playing state since radio receive audio is played continuously.
        newSession.setPlaybackState(new PlaybackState.Builder()
                .setActions(PlaybackState.ACTION_PLAY | PlaybackState.ACTION_PAUSE
                        | PlaybackState.ACTION_PLAY_PAUSE)
                .setState(PlaybackState.STATE_PLAYING, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 1.0f)
                .build());
        newSession.setActive(true);
        session = newSession;
        Log.i(TAG, "Headset button PTT enabled");
    }

    public synchronized void release() {
        if (session == null) {
            return;
        }
        session.setActive(false);
        session.release();
        session = null;
        Log.i(TAG, "Headset button PTT disabled");
    }
}
