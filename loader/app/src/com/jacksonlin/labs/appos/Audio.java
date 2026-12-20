package com.jacksonlin.labs.appos;

import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioFocusRequest;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTrack;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * M8-01 (docs/12 §11.3, docs/11 F-DEV-02): the guest's sound on the phone's speaker or headset.
 *
 * While an instance runs the App holds the stream {@code open-pipe appos.pcm} (Ctl). The service
 * sends nothing on it until the guest's audio HAL plays: then a 20-byte header ({@link Ctl.Pcm})
 * and raw S16_LE PCM. One {@link AudioTrack} (MODE_STREAM, USAGE_MEDIA) is built from the header
 * and fed with blocking writes, which is the backpressure the service relies on. When the guest
 * reconfigures or goes to standby the service ends the stream; the App releases the track and
 * opens the next stream. The service never waits for the App: a frozen App costs the guest only
 * the sound (snd.rs drains by the wall clock).
 *
 * Audio focus as an ordinary media App (docs/12 §11.3): AUDIOFOCUS_GAIN when the track starts;
 * on a loss the track's volume goes to 0 (the guest is not told and keeps playing), on a gain it
 * comes back; abandoned when the track ends.
 *
 * Log lines (tag M1): "audio: stream open: R Hz C ch period P" and "audio: stream ended: N frames
 * written, peak V" — the device case's measure, besides the test hook below.
 */
final class Audio {
    private Audio() {}

    private static final String TAG = "M1";
    private static final Object LOCK = new Object();
    private static Context context;
    private static boolean running;
    /** Bumped by every start and end: a thread of an older instance finds it changed. */
    private static int generation;
    private static ParcelFileDescriptor current;

    /** The resident instance started: hold appos.pcm while it runs. */
    static void instanceStarted(Context c) {
        synchronized (LOCK) {
            context = c.getApplicationContext();
            running = true;
            final int gen = ++generation;
            Thread t = new Thread(new Runnable() {
                @Override public void run() { serve(gen); }
            }, "appos-audio");
            t.setDaemon(true);
            t.start();
        }
    }

    /** The instance ended: its stream is gone with it. */
    static void instanceEnded() {
        synchronized (LOCK) {
            running = false;
            generation++;
            shutdown(current);
            current = null;
        }
    }

    private static boolean current(int gen) {
        synchronized (LOCK) { return running && gen == generation; }
    }

    private static void shutdown(ParcelFileDescriptor pfd) {
        if (pfd == null) return;
        try { Os.shutdown(pfd.getFileDescriptor(), OsConstants.SHUT_RDWR); } catch (Exception ignored) { }
    }

    private static boolean pause(long ms) {
        try { Thread.sleep(ms); return true; } catch (InterruptedException e) { return false; }
    }

    /** Stream after stream while the instance runs. */
    private static void serve(int gen) {
        while (current(gen)) {
            ParcelFileDescriptor pfd;
            try {
                pfd = Ctl.openPipe(Ctl.Pcm.PIPE, 30000);
            } catch (Ctl.CtlException error) {
                Log.w(TAG, "audio: open-pipe: " + error.error);
                if (error.errno == 2) return;              // ENOENT: a service without sound
                if (!pause(2000)) return;
                continue;
            } catch (java.net.SocketTimeoutException waiting) {
                continue;                                  // the service has not attached yet
            } catch (IOException error) {
                Log.w(TAG, "audio: open-pipe: " + error);
                if (!pause(2000)) return;
                continue;
            } catch (InterruptedException stop) {
                return;
            }
            synchronized (LOCK) {
                if (!current(gen)) {
                    try { pfd.close(); } catch (IOException ignored) { }
                    return;
                }
                current = pfd;
            }
            Context c;
            synchronized (LOCK) { c = context; }
            try {
                play(c, pfd.getFileDescriptor());
            } finally {
                synchronized (LOCK) { if (current == pfd) current = null; }
                try { pfd.close(); } catch (IOException ignored) { }
            }
            // A service that ends streams at once must not make this a hot loop.
            if (!pause(100)) return;
        }
    }

    /** What one stream came to. */
    static final class Result {
        Ctl.Pcm pcm;
        long frames;
        int peak;
        String json() {
            return String.format(Locale.ROOT, "{\"frames\":%d,\"rate\":%d,\"channels\":%d,\"peak\":%d}",
                    frames, pcm == null ? 0 : pcm.rate, pcm == null ? 0 : pcm.channels, peak);
        }
    }

    private static boolean fully(InputStream in, byte[] b) throws IOException {
        int have = 0;
        while (have < b.length) {
            int n = in.read(b, have, b.length - have);
            if (n <= 0) return false;
            have += n;
        }
        return true;
    }

    /** One stream, to its end: header, track, frames. Never throws. */
    static Result play(Context c, FileDescriptor fd) {
        Result r = new Result();
        AudioTrack track = null;
        AudioManager am = c == null ? null : (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
        AudioFocusRequest focus = null;
        try (FileInputStream in = new FileInputStream(fd)) {
            byte[] head = new byte[Ctl.Pcm.HEADER_SIZE];
            if (!fully(in, head)) return r;                // ended before any sound
            Ctl.Pcm pcm = Ctl.Pcm.parse(head);
            if (pcm == null) {
                Log.w(TAG, "audio: not a PCM header; stream dropped");
                return r;
            }
            r.pcm = pcm;
            int mask = pcm.channels == 1 ? AudioFormat.CHANNEL_OUT_MONO : AudioFormat.CHANNEL_OUT_STEREO;
            int min = AudioTrack.getMinBufferSize(pcm.rate, mask, AudioFormat.ENCODING_PCM_16BIT);
            int size = Math.max(Math.max(min, 0) * 2, pcm.periodFrames * pcm.frameBytes() * 2);
            final AudioTrack t = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                    .setAudioFormat(new AudioFormat.Builder().setSampleRate(pcm.rate)
                            .setChannelMask(mask).setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setBufferSizeInBytes(size).build();
            track = t;
            if (am != null) {
                focus = new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                        .setWillPauseWhenDucked(false)
                        .setOnAudioFocusChangeListener(new AudioManager.OnAudioFocusChangeListener() {
                            @Override public void onAudioFocusChange(int change) {
                                // The guest does not pause: silence it while another App has focus.
                                float v = change == AudioManager.AUDIOFOCUS_GAIN ? 1f
                                        : change == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK ? 0.2f : 0f;
                                try { t.setVolume(v); } catch (Exception ignored) { }
                            }
                        }).build();
                if (am.requestAudioFocus(focus) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) t.setVolume(0f);
            }
            t.play();
            Log.i(TAG, String.format(Locale.ROOT, "audio: stream open: %d Hz %d ch period %d",
                    pcm.rate, pcm.channels, pcm.periodFrames));
            int fb = pcm.frameBytes();
            byte[] buf = new byte[Math.max(pcm.periodFrames, 256) * fb];
            int have = 0;
            int n;
            while ((n = in.read(buf, have, buf.length - have)) > 0) {
                have += n;
                int whole = have - have % fb;
                for (int i = 0; i + 1 < whole; i += 2) {
                    int s = Math.abs((short) ((buf[i] & 0xff) | buf[i + 1] << 8));
                    if (s > r.peak) r.peak = s;
                }
                int off = 0;
                while (off < whole) {
                    int w = t.write(buf, off, whole - off);   // blocking
                    if (w <= 0) throw new IOException("AudioTrack.write " + w);
                    off += w;
                }
                r.frames += whole / fb;
                System.arraycopy(buf, whole, buf, 0, have - whole);
                have -= whole;
            }
        } catch (Exception error) {
            Log.w(TAG, "audio: stream: " + error);
        } finally {
            if (track != null) {
                try { track.stop(); } catch (Exception ignored) { }
                track.release();
            }
            if (am != null && focus != null) am.abandonAudioFocusRequest(focus);
            if (r.pcm != null) {
                Log.i(TAG, "audio: stream ended: " + r.frames + " frames written, peak " + r.peak);
            }
        }
        return r;
    }

    // -- the test hook (debug builds; Main.runLoader) ---------------------------------------------
    // m8_01_audio's device case plays the App's part of the control channel for an instance of its
    // own. Each connection to this hook (same uid only) sends one command byte:
    //   'p' with one fd (SCM_RIGHTS): an appos.pcm stream the case opened. The hook plays it with
    //       the resident code above and, when it ends, answers one line: Result.json() + "\n".
    //   'd': the hook answers this APK's classes.dex, a u32le length and the bytes, for the case to
    //       copy into the guest and run Tone there with app_process.

    private static String hook;

    /** The abstract name of the hook, made on first use; null when it cannot listen. */
    static String testHook(final Context app) {
        synchronized (LOCK) {
            if (hook != null) return hook;
            byte[] random = new byte[6];
            new SecureRandom().nextBytes(random);
            StringBuilder name = new StringBuilder("com.jacksonlin.labs.appos.audio.");
            for (byte b : random) name.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            final LocalServerSocket server;
            try {
                server = new LocalServerSocket(name.toString());
            } catch (IOException e) {
                Log.e("M1-ERR", "audio: hook", e);
                return null;
            }
            Thread accept = new Thread(new Runnable() {
                @Override public void run() { hookLoop(server, app.getApplicationContext()); }
            }, "appos-audio-hook");
            accept.setDaemon(true);
            accept.start();
            hook = name.toString();
            return hook;
        }
    }

    private static void hookLoop(LocalServerSocket server, final Context app) {
        while (true) {
            final LocalSocket peer;
            try {
                peer = server.accept();
            } catch (IOException e) {
                return;
            }
            Thread t = new Thread(new Runnable() {
                @Override public void run() { hookServe(peer, app); }
            }, "appos-audio-hook-conn");
            t.setDaemon(true);
            t.start();
        }
    }

    private static void hookServe(LocalSocket peer, Context app) {
        try {
            if (peer.getPeerCredentials().getUid() != android.os.Process.myUid()) return;
            InputStream in = peer.getInputStream();
            OutputStream out = peer.getOutputStream();
            int cmd = in.read();
            if (cmd == 'p') {
                FileDescriptor[] fds = peer.getAncillaryFileDescriptors();
                if (fds == null || fds.length != 1) return;
                ParcelFileDescriptor pfd = ParcelFileDescriptor.adoptFd(dupClose(fds));
                try {
                    Result r = play(app, pfd.getFileDescriptor());
                    out.write((r.json() + "\n").getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } finally {
                    pfd.close();
                }
            } else if (cmd == 'd') {
                byte[] dex = ownDex(app);
                byte[] len = {(byte) dex.length, (byte) (dex.length >> 8), (byte) (dex.length >> 16), (byte) (dex.length >> 24)};
                out.write(len);
                out.write(dex);
                out.flush();
            }
        } catch (Exception e) {
            Log.w(TAG, "audio: hook: " + e);
        } finally {
            try { peer.close(); } catch (IOException ignored) { }
        }
    }

    /** The one received fd as a raw descriptor this side owns. */
    private static int dupClose(FileDescriptor[] fds) throws IOException {
        try {
            return ParcelFileDescriptor.dup(fds[0]).detachFd();
        } finally {
            try { Os.close(fds[0]); } catch (Exception ignored) { }
        }
    }

    private static byte[] ownDex(Context app) throws IOException {
        try (ZipFile apk = new ZipFile(app.getApplicationInfo().sourceDir)) {
            ZipEntry e = apk.getEntry("classes.dex");
            if (e == null) throw new IOException("no classes.dex");
            try (InputStream in = apk.getInputStream(e)) {
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
                return b.toByteArray();
            }
        }
    }

    /**
     * Run inside the guest by m8_01_audio, as the shell user:
     * {@code CLASSPATH=<this dex> app_process / com.jacksonlin.labs.appos.Audio\$Tone <ms>}. A 440 Hz sine at half
     * scale, 48000 Hz stereo, through an ordinary AudioTrack (USAGE_MEDIA), so it takes the guest's
     * real path: AudioFlinger, the audio HAL, /dev/snd. Prints "tone: <frames> frames" when the
     * last frame has played. Uses only the framework, nothing of the App.
     */
    public static final class Tone {
        public static void main(String[] args) throws Exception {
            int ms = args.length > 0 ? Integer.parseInt(args[0]) : 3000;
            int rate = 48000;
            int mask = AudioFormat.CHANNEL_OUT_STEREO;
            int min = AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT);
            AudioTrack t = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                    .setAudioFormat(new AudioFormat.Builder().setSampleRate(rate)
                            .setChannelMask(mask).setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setBufferSizeInBytes(Math.max(min, 4096) * 2).build();
            long total = (long) rate * ms / 1000;
            short[] chunk = new short[960 * 2];
            t.play();
            long done = 0;
            double phase = 0, step = 2 * Math.PI * 440 / rate;
            while (done < total) {
                int frames = (int) Math.min(960, total - done);
                for (int i = 0; i < frames; i++) {
                    short v = (short) (Math.sin(phase) * 16000);
                    phase += step;
                    chunk[2 * i] = v;
                    chunk[2 * i + 1] = v;
                }
                int off = 0;
                while (off < frames * 2) {
                    int w = t.write(chunk, off, frames * 2 - off);
                    if (w <= 0) throw new IllegalStateException("write " + w);
                    off += w;
                }
                done += frames;
            }
            long deadline = System.currentTimeMillis() + ms + 5000;
            while (t.getPlaybackHeadPosition() < total && System.currentTimeMillis() < deadline) Thread.sleep(20);
            int head = t.getPlaybackHeadPosition();
            t.stop();
            t.release();
            System.out.println("tone: " + done + " frames, head " + head);
            System.out.flush();
            // AudioTrack leaves non-daemon threads behind: app_process would not end on its own.
            System.exit(0);
        }
    }
}
