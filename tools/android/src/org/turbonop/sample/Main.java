package org.turbonop.sample;

import org.turbonop.shared.Shared;

/** What the sample application starts with. */
public class Main extends android.app.Activity {
    static {
        System.loadLibrary("sample");
    }

    private int count;

    /** The native library's. */
    static native int triple(int value);

    @Override
    protected void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.main);
        count += triple(Shared.twice(count));
        android.util.Log.i("sample", describe(count));
    }

    static String describe(int count) {
        try {
            return "the count is " + Integer.parseInt(Integer.toString(count));
        } catch (NumberFormatException e) {
            return "no count: " + e.getMessage();
        }
    }
}
