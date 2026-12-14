package com.example.sigcheckdemo;

import android.app.Activity;
import android.os.Bundle;

/* dex2c: everything is in libBeru.so.
 * The screen, the text and the colour, the check, the log line and the
 * result. The dex keeps one class, one native call and no text at all. */
public class MainActivity extends Activity {

    static {
        System.loadLibrary("Beru");
    }

    private native void nativeMain();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        nativeMain();
    }
}
