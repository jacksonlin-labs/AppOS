package dev.appos.p0.hello;

import android.app.Activity;
import android.content.ContentValues;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Process;
import android.provider.MediaStore;
import android.util.Log;
import android.view.WindowManager;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class Main extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
        String abis = Arrays.toString(Build.SUPPORTED_ABIS);
        TextView text = new TextView(this);
        text.setText("P0 hello\n" + Build.FINGERPRINT + "\n" + abis + "\nuid=" + Process.myUid());
        setContentView(text);
        try (FileOutputStream output = new FileOutputStream(new File(getFilesDir(), "marker.txt"))) {
            output.write("P0 hello\n".getBytes(StandardCharsets.UTF_8));
            Log.i("P0HELLO", "main ok uid=" + Process.myUid() + " abi=" + abis);
        } catch (Exception error) {
            Log.i("P0HELLO", "main error " + error);
        }
        if (getIntent().getBooleanExtra("mediastore", false)) {
            try {
                if (Build.VERSION.SDK_INT < 29) throw new UnsupportedOperationException("MediaStore Downloads requires API 29");
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, "p0-hello.txt");
                values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/");
                Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new IllegalStateException("insert returned null");
                try (OutputStream output = getContentResolver().openOutputStream(uri)) {
                    if (output == null) throw new IllegalStateException("openOutputStream returned null");
                    output.write("P0 hello shared storage\n".getBytes(StandardCharsets.UTF_8));
                }
                Log.i("P0HELLO", "mediastore uri=" + uri);
            } catch (Exception error) {
                Log.i("P0HELLO", "mediastore uri=" + error);
            }
        }
        Log.i("P0HELLO", "extdir=" + getExternalFilesDir(null)
                + " state=" + Environment.getExternalStorageState());
    }
}
