package com.example.sigcheckdemo;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.TextView;

/* Diagnostic screen for test builds only.
 * Same check as the shipped app, but the report line is shown on the screen
 * and the app does not crash, so a screenshot is enough to see the flags.
 * All text comes from the native library.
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
        output.setTextSize(24);
        output.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        output.setGravity(Gravity.CENTER);
        setContentView(output);

        nativeVerify();

        output.setTextColor(nativeColor());

        /* Diagnostics: word, then the full report, on the screen. */
        StringBuilder sb = new StringBuilder();
        sb.append(nativeWord()).append("\n\n");
        sb.append(nativeLog());
        sb.append("\n\n").append(nativeTag());
        output.setText(sb.toString());
    }
}
