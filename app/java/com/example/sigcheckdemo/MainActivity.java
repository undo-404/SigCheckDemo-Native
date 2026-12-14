package com.example.sigcheckdemo;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.TextView;

/* One screen, one text view, no button.
 * The check runs by itself when the app opens.
 * A bad signature (or a bad runtime) crashes the app.
 *
 * No readable text is kept in the dex. Every word comes from the byte
 * table below and is decoded at run time.
 */
public class MainActivity extends Activity {

    static {
        System.loadLibrary("Beru");
    }

    private static native int nativeVerify();
    private static native int nativeFlags();
    private static native int nativeDetail();

    /* Decoded text table. Offsets and lengths are in T. */
    private static final byte[] S = {
        (byte)0x08, (byte)0x0b, (byte)0x0e, (byte)0x33, (byte)0x1f, (byte)0x1b, (byte)0xe6, (byte)0xe7, (byte)0xd7, (byte)0xff, (byte)0xcc, (byte)0xc7,
        (byte)0x14, (byte)0x07, (byte)0x12, (byte)0x12, (byte)0xe2, (byte)0xfe, (byte)0xe4, (byte)0xea, (byte)0xfa, (byte)0x86, (byte)0xce, (byte)0xdc,
        (byte)0xde, (byte)0xa1, (byte)0xa2, (byte)0xf0, (byte)0xb1, (byte)0xbf, (byte)0x8c, (byte)0x80, (byte)0x96, (byte)0x9e, (byte)0x2b, (byte)0xc1,
        (byte)0xd9, (byte)0xdb, (byte)0xdf, (byte)0xe9, (byte)0xe2, (byte)0xea, (byte)0xd6, (byte)0xd9, (byte)0xc0, (byte)0xca, (byte)0xe8, (byte)0xeb,
        (byte)0xe6, (byte)0xf9, (byte)0xe8, (byte)0x97, (byte)0xdb, (byte)0xd7, (byte)0xd0, (byte)0xf4, (byte)0xee, (byte)0xe0, (byte)0xfc, (byte)0x84,
        (byte)0xc2, (byte)0xd0, (byte)0xee, (byte)0xe2, (byte)0xfc, (byte)0xed, (byte)0x8f, (byte)0xd7, (byte)0xeb, (byte)0xfa, (byte)0xf2, (byte)0xf6,
        (byte)0x88, (byte)0x8c, (byte)0xd7, (byte)0x91, (byte)0x87, (byte)0xc8, (byte)0x88, (byte)0x8c, (byte)0xbb, (byte)0x8c, (byte)0xdd, (byte)0x87,
        (byte)0x8f, (byte)0xca, (byte)0x9d,
    };

    /* off, len pairs. Index = id * 2. */
    private static final int[] T = {
        0, 12, 12, 22, 34, 8, 42, 10, 52, 8, 60, 7, 67, 7, 74, 2, 76, 5, 81, 3, 84, 3,
    };

    private static final int TAG = 0;
    private static final int CRASH = 1;
    private static final int VERIFIED_W = 2;
    private static final int SUSPICIOUS_W = 3;
    private static final int TAMPERED_W = 4;
    private static final int UNKNOWN_W = 5;
    private static final int INVALID_W = 6;
    private static final int R = 7;
    private static final int F = 8;
    private static final int N = 9;

    private static String str(int id) {
        int off = T[id * 2];
        int len = T[id * 2 + 1];
        char[] c = new char[len];
        for (int i = 0; i < len; i++) {
            c[i] = (char) ((S[off + i] ^ (0x5b + i * 7 + off)) & 0xff);
        }
        return new String(c);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        TextView output = new TextView(this);
        output.setTextSize(34);
        output.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        output.setGravity(Gravity.CENTER);
        setContentView(output);

        int result = nativeVerify();
        int flags = nativeFlags();
        int detail = nativeDetail();

        output.setTextColor(result == 1 ? Color.rgb(0, 128, 0) : Color.rgb(200, 0, 0));
        output.setText(resultName(result));

        /* Full report goes to logcat only, never to the screen. */
        StringBuilder sb = new StringBuilder();
        sb.append(str(R)).append(result).append(str(F)).append(Integer.toHexString(flags));
        sb.append(str(N)).append(detail);
        Log.i(str(TAG), sb.toString());

        if (result != 1) {
            /* Let the word show for a moment, then crash the app. */
            output.postDelayed(new Runnable() {
                @Override
                public void run() {
                    throw new SecurityException(str(CRASH));
                }
            }, 600);
        }
    }

    private static String resultName(int r) {
        switch (r) {
            case 1:  return str(VERIFIED_W);
            case 2:  return str(SUSPICIOUS_W);
            case 3:  return str(TAMPERED_W);
            case 0:  return str(UNKNOWN_W);
            default: return str(INVALID_W);
        }
    }
}
