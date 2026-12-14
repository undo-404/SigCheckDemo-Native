package com.example.sigcheckdemo;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.TextView;

/* One screen, one text view, no button.
 * The check runs by itself when the app opens.
 * A bad signature (or a bad runtime) crashes the app.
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
    private static native String nativeCrash();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        TextView output = new TextView(this);
        output.setTextSize(34);
        output.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        output.setGravity(Gravity.CENTER);
        setContentView(output);

        int result = nativeVerify();

        output.setTextColor(nativeColor());
        output.setText(nativeWord());

        /* Full report goes to logcat only, never to the screen. */
        Log.i(nativeTag(), nativeLog());

        if (result != 1) {
            /* Let the word show for a moment, then crash the app. */
            output.postDelayed(new Runnable() {
                @Override
                public void run() {
                    throw new SecurityException(nativeCrash());
                }
            }, 600);
        }
    }
}
