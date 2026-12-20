package dev.appos.testnoarm64;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

public final class Main extends Activity {
    private static native int answer();

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        System.loadLibrary("apposnoarm");
        Log.i("APPOSNOARM", "answer=" + answer());
    }
}
