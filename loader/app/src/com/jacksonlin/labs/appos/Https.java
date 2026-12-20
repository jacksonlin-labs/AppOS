package com.jacksonlin.labs.appos;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

/**
 * M5-10 (docs/12 §7.3): Fetch's HTTP over HttpsURLConnection, in the App's own process
 * (the guest never reaches the network: M5-06's gate). Only the official direct link:
 * https to dl.google.com, no redirect followed (a 3xx is an unexpected status and the
 * download fails), and no transparent gzip, so Content-Length and Content-Range are the
 * file's own bytes.
 */
final class Https implements Fetch.Http {
    static final String HOST = "dl.google.com";
    static final int CONNECT_MS = 20000, READ_MS = 30000;

    /** Whether url is one this class fetches: https, host dl.google.com, default port. */
    static boolean official(String url) {
        try {
            URL u = new URL(url);
            return "https".equals(u.getProtocol()) && HOST.equals(u.getHost()) && u.getPort() == -1
                    && u.getUserInfo() == null;
        } catch (Exception error) {
            return false;
        }
    }

    /** An opened GET of url; the caller closes it. */
    static HttpsURLConnection open(String url) throws IOException {
        if (!official(url)) throw new IOException("not the official address: " + url);
        HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(CONNECT_MS);
        c.setReadTimeout(READ_MS);
        c.setUseCaches(false);
        c.setRequestProperty("Accept-Encoding", "identity");
        return c;
    }

    @Override public Fetch.Response get(String url, long offset, String validator) throws IOException {
        final HttpsURLConnection c = open(url);
        if (offset > 0) {
            c.setRequestProperty("Range", "bytes=" + offset + "-");
            if (validator != null) c.setRequestProperty("If-Range", validator);
        }
        try {
            c.connect();
            c.getResponseCode();
        } catch (IOException error) {
            c.disconnect();
            throw error;
        }
        return new Fetch.Response() {
            @Override public int code() throws IOException { return c.getResponseCode(); }
            @Override public String header(String name) { return c.getHeaderField(name); }
            @Override public InputStream body() throws IOException { return c.getInputStream(); }
            @Override public void close() { c.disconnect(); }
        };
    }
}
