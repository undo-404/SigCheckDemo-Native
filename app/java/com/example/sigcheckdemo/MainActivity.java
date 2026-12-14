package com.example.sigcheckdemo;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.TextView;

/* One screen, one text view, no button.
 * The check runs by itself when the app opens.
 * The screen shows Verified or Failed. The app does not crash.
 *
 * No text and no result logic is left in the dex: the native library returns
 * the word, the colour, the log line and the crash message.
 */
public class MainActivity extends Activity {

    static {
        System.loadLibrary("Beru");
    }

    private static native int nativeVerify();
    private static native int nativeColor();
    private static native String nativeWord();
    private static native String nativeLog();
    private static native String nativeTag();
    private static native void nativeFailGuard();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        TextView output = new TextView(this);
        output.setTextSize(34);
        output.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        output.setGravity(Gravity.CENTER);
        setContentView(output);

        nativeVerify();

        output.setTextColor(nativeColor());
        output.setText(nativeWord());

        /* Full report goes to logcat only, never to the screen. */
        Log.i(nativeTag(), nativeLog());

        /* Kept for the native method table. It does nothing now: a failed
         * check only changes the word, it does not kill the process. */
        nativeFailGuard();
    }
}
