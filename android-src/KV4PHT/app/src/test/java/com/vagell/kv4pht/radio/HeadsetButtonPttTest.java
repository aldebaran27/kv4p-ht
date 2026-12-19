package com.vagell.kv4pht.radio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.os.Handler;
import android.os.Looper;
import android.view.KeyEvent;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** Verifies which headset button events toggle PTT. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class HeadsetButtonPttTest {

    private HeadsetButtonPtt ptt;
    private int toggles;

    @Before
    public void setUp() {
        toggles = 0;
        ptt = new HeadsetButtonPtt(RuntimeEnvironment.getApplication(),
                new Handler(Looper.getMainLooper()), () -> toggles++);
    }

    @Test
    public void headsetAndPlayPauseKeysArePttKeys() {
        assertTrue(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_HEADSETHOOK));
        assertTrue(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE));
        assertTrue(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_MEDIA_PLAY));
        assertTrue(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_MEDIA_PAUSE));
        assertFalse(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_MEDIA_NEXT));
        assertFalse(HeadsetButtonPtt.isPttKey(KeyEvent.KEYCODE_VOLUME_UP));
    }

    @Test
    public void onlyFirstKeyDownToggles() {
        int key = KeyEvent.KEYCODE_HEADSETHOOK;
        assertTrue(ptt.shouldToggle(key, KeyEvent.ACTION_DOWN, 0, 10_000));
        assertFalse(ptt.shouldToggle(key, KeyEvent.ACTION_DOWN, 1, 10_050)); // auto-repeat
        assertFalse(ptt.shouldToggle(key, KeyEvent.ACTION_UP, 0, 10_100));
    }

    @Test
    public void pressesInsideDebounceWindowAreIgnored() {
        int key = KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE;
        assertTrue(ptt.shouldToggle(key, KeyEvent.ACTION_DOWN, 0, 10_000));
        assertFalse(ptt.shouldToggle(key, KeyEvent.ACTION_DOWN, 0,
                10_000 + HeadsetButtonPtt.DEBOUNCE_MS - 1));
        assertTrue(ptt.shouldToggle(key, KeyEvent.ACTION_DOWN, 0,
                10_000 + HeadsetButtonPtt.DEBOUNCE_MS));
    }

    @Test
    public void nonPttKeysNeverToggle() {
        assertFalse(ptt.shouldToggle(KeyEvent.KEYCODE_MEDIA_NEXT, KeyEvent.ACTION_DOWN, 0, 10_000));
    }

    @Test
    public void enableAndReleaseManageSession() {
        assertFalse(ptt.isEnabled());
        ptt.setEnabled(true);
        assertTrue(ptt.isEnabled());
        ptt.setEnabled(true); // idempotent
        assertTrue(ptt.isEnabled());
        ptt.setEnabled(false);
        assertFalse(ptt.isEnabled());
        assertEquals(0, toggles);
    }
}
