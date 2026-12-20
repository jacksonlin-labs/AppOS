package dev.appos.p0.hello;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.util.Arrays;

public final class Net extends Activity {
    private TextView text;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        text = new TextView(this);
        setContentView(text);
        final String host = extra("host", "dl.google.com");
        final String ip = extra("ip", "1.1.1.1");
        final String url = extra("url", "http://connectivitycheck.gstatic.com/generate_204");
        new Thread(new Runnable() {
            @Override public void run() { probe(host, ip, url); }
        }, "p0-net").start();
    }

    private String extra(String name, String fallback) {
        String value = getIntent().getStringExtra(name);
        return value == null ? fallback : value;
    }

    private void line(String message) {
        final String single = message.replace("\n", "\\n").replace("\r", "\\r");
        Log.i("P0HELLO", single);
        runOnUiThread(new Runnable() {
            @Override public void run() { text.append(single + "\n"); }
        });
    }

    private void probe(String host, String ip, String url) {
        try {
            ConnectivityManager manager = getSystemService(ConnectivityManager.class);
            Network network = manager.getActiveNetwork();
            line("net active=" + network + " caps="
                    + (network == null ? null : manager.getNetworkCapabilities(network)));
        } catch (Exception error) {
            line("net active=null caps=null error=" + error);
        }
        try {
            line("net dns " + host + " -> " + Arrays.toString(InetAddress.getAllByName(host)));
        } catch (Exception error) {
            line("net dns " + host + " -> " + error);
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ip, 80), 5000);
            line("net tcp " + ip + ":80 -> ok");
        } catch (Exception error) {
            line("net tcp " + ip + ":80 -> " + error);
        }
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(8000);
            line("net http " + url + " -> " + connection.getResponseCode());
        } catch (Exception error) {
            line("net http " + url + " -> " + error);
        } finally {
            if (connection != null) connection.disconnect();
        }
        line("net done");
    }
}
