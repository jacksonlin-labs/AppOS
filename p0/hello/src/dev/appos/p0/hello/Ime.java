package dev.appos.p0.hello;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Log;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;

public final class Ime extends Activity {
    private EditText input;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        input = new EditText(this);
        input.setHint("Type here to probe the soft keyboard");
        input.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                Log.i("P0HELLO", "ime text=" + s.toString().replace("\n", "\\n").replace("\r", "\\r"));
            }
            @Override public void afterTextChanged(Editable s) {}
        });
        setContentView(input, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    @Override protected void onResume() {
        super.onResume();
        input.requestFocus();
        input.post(new Runnable() {
            @Override public void run() {
                getSystemService(InputMethodManager.class).showSoftInput(input, InputMethodManager.SHOW_IMPLICIT);
            }
        });
    }

    @Override public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) return;
        input.postDelayed(new Runnable() {
            @Override public void run() {
                InputMethodManager manager = getSystemService(InputMethodManager.class);
                manager.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT);
                WindowInsets insets = input.getRootWindowInsets();
                boolean visible = Build.VERSION.SDK_INT >= 30 && insets != null
                        && insets.isVisible(WindowInsets.Type.ime());
                Log.i("P0HELLO", "ime shown=" + manager.isAcceptingText()
                        + " insets_ime_visible=" + visible);
            }
        }, 1000);
    }
}
