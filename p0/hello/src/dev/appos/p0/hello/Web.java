package dev.appos.p0.hello;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.WindowManager;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public final class Web extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
        try {
            WebView web = new WebView(this);
            web.getSettings().setJavaScriptEnabled(true);
            web.setWebChromeClient(new WebChromeClient() {
                @Override public void onReceivedTitle(WebView view, String title) {
                    Log.i("P0HELLO", "web title=" + title.replace("\n", "\\n").replace("\r", "\\r"));
                }
            });
            web.setWebViewClient(new WebViewClient() {
                @Override public void onPageFinished(WebView view, String url) {
                    Log.i("P0HELLO", "web finished");
                }
            });
            setContentView(web);
            String url = getIntent().getStringExtra("url");
            if (url != null) {
                web.loadUrl(url);
            } else {
                web.loadDataWithBaseURL(null, "<!doctype html><html><head>"
                        + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                        + "<style>html,body{margin:0;min-height:100%;background:#0a7d32;color:white;}"
                        + "body{font:64px sans-serif;}</style></head><body>P0 WEBVIEW"
                        + "<script>document.title='p0-js-ok';</script></body></html>",
                        "text/html", "utf-8", null);
            }
        } catch (Exception error) {
            Log.i("P0HELLO", "web error " + error);
        }
    }
}
