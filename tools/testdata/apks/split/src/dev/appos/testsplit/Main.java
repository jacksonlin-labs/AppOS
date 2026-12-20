package dev.appos.testsplit;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import android.widget.TextView;

/** M6-10: the install check's split app; its library comes only from the ABI split. */
public final class Main extends Activity {
    private static native String hello();

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ApplicationInfo info = getApplicationInfo();
        int splits = info.splitSourceDirs == null ? 0 : info.splitSourceDirs.length;
        // No catch: without config.arm64_v8a the app dies here, so a live .Main proves the split.
        System.loadLibrary("appossplit");
        String lib = hello();
        int id = getResources().getIdentifier("greeting", "string", getPackageName());
        String greeting = id == 0 ? "?" : getString(id);
        String line = "main ok uid=" + Process.myUid() + " splits=" + splits + " lib=" + lib;
        Log.i("APPOSSPLIT", line);
        TextView text = new TextView(this);
        text.setText("AppOS split test\n" + line + "\n" + greeting);
        setContentView(text);
    }
}
