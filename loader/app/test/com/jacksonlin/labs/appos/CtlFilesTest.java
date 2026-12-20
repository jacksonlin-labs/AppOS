package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M7-08: Ctl.Files, the App's side of import / list-dir / export (docs/12 §8.4). */
final class CtlFilesTest {
    private CtlFilesTest() {}

    private static Map<String, Object> entry(Object name, Object type, Object size, Object mtime) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        if (name != null) m.put("name", name);
        if (type != null) m.put("type", type);
        if (size != null) m.put("size", size);
        if (mtime != null) m.put("mtime", mtime);
        return m;
    }

    private static Ctl.Header listing(List<Object> entries, Object more, Object skipped) {
        Object[] kv = more == null ? new Object[] {"path", "Download", "entries", entries, "skipped", skipped}
                : new Object[] {"path", "Download", "entries", entries, "more", more, "skipped", skipped};
        Ctl.Header ok = Ctl.Header.ok(5);
        for (int i = 0; i < kv.length; i += 2) ok.fields.put((String) kv[i], kv[i + 1] instanceof Integer ? (long) (Integer) kv[i + 1] : kv[i + 1]);
        return ok;
    }

    private static boolean refused(List<Object> entries) {
        try { Ctl.Files.parseList(listing(entries, false, 0L)); return false; }
        catch (java.io.IOException expected) { return true; }
    }

    static void run() {
        test("files importName makes a name the service takes", new Case() {
            @Override public void run() {
                equal("photo.jpg", Ctl.Files.importName("photo.jpg"));
                equal("a_b_c", Ctl.Files.importName("a/b\\c"));
                equal("_bashrc", Ctl.Files.importName(".bashrc"));
                equal("_.x", Ctl.Files.importName("..x"));
                equal("a_b", Ctl.Files.importName("a\nb"));
                equal("a_b", Ctl.Files.importName("a‮b"));
                equal("file", Ctl.Files.importName(""));
                equal("file", Ctl.Files.importName(null));
                equal("file", Ctl.Files.importName("   "));
                equal("中文 名.jpg", Ctl.Files.importName("中文 名.jpg"));
                StringBuilder s = new StringBuilder();
                for (int i = 0; i < 200; i++) s.append("中");
                String cut = Ctl.Files.importName(s + ".jpg");
                check(cut.endsWith(".jpg") && cut.getBytes(StandardCharsets.UTF_8).length <= 255, "long name kept its extension");
                check(Ctl.Files.nameOk(cut), "a cut name is a good name");
                String plain = Ctl.Files.importName(s.toString());
                check(plain.getBytes(StandardCharsets.UTF_8).length <= 255 && Ctl.Files.nameOk(plain), "long name cut");
            }
        });
        test("files nameOk mirrors the service's check", new Case() {
            @Override public void run() {
                check(Ctl.Files.nameOk("a.jpg") && Ctl.Files.nameOk(".nomedia") && Ctl.Files.nameOk("..."), "good names");
                for (String bad : new String[] {"", ".", "..", "a/b", "a\\b", "a\u0000", "a\u007f", "a\u0085", "\t"})
                    check(!Ctl.Files.nameOk(bad), "refused: " + bad);
                StringBuilder s = new StringBuilder();
                for (int i = 0; i < 255; i++) s.append('x');
                check(Ctl.Files.nameOk(s.toString()), "255 bytes");
                check(!Ctl.Files.nameOk(s + "x"), "256 bytes");
                check(!Ctl.Files.nameOk(s.substring(1) + "é"), "256 bytes across a character");
            }
        });
        test("files shown replaces control and bidi characters", new Case() {
            @Override public void run() {
                equal("a�b�c", Ctl.Files.shown("a‮b\nc"));
                equal("x�.jpg", Ctl.Files.shown("x⁦.jpg"));
                equal("中文😀", Ctl.Files.shown("中文😀"));
            }
        });
        test("files child and parent", new Case() {
            @Override public void run() throws Exception {
                equal("Download", Ctl.Files.child("", "Download"));
                equal("Download/a", Ctl.Files.child("Download", "a"));
                equal("Download", Ctl.Files.parent("Download/a"));
                equal("", Ctl.Files.parent("Download"));
                throwsType(IllegalArgumentException.class, new Case() {
                    @Override public void run() { Ctl.Files.child("Download", ".."); }
                });
            }
        });
        test("files parseList takes a good reply and refuses a bad one", new Case() {
            @Override public void run() throws Exception {
                List<Object> entries = new ArrayList<Object>();
                entries.add(entry("DCIM", "d", null, null));
                entries.add(entry("b.jpg", "f", 5L, 1700000000000L));
                entries.add(entry("ln", "l", null, null));
                Ctl.Files.Listing l = Ctl.Files.parseList(listing(entries, true, 2L));
                equal(3, l.entries.size());
                equal('f', l.entries.get(1).type);
                equal(5L, l.entries.get(1).size);
                check(l.more, "more");
                equal(2L, l.skipped);
                List<Object> bad = new ArrayList<Object>();
                bad.add(entry("../x", "f", 1L, 1L));
                check(refused(bad), "a path for a name");
                bad.clear(); bad.add(entry("a\u0001", "d", null, null));
                check(refused(bad), "a control character");
                bad.clear(); bad.add(entry("a", "x", null, null));
                check(refused(bad), "an unknown type");
                bad.clear(); bad.add(entry("a", "f", -1L, 1L));
                check(refused(bad), "a negative size");
                bad.clear(); bad.add(entry("a", "f", null, 1L));
                check(refused(bad), "a file with no size");
                bad.clear(); bad.add(entry(null, "f", 1L, 1L));
                check(refused(bad), "no name");
                try {
                    Ctl.Files.parseList(listing(new ArrayList<Object>(), null, 0L));
                    check(false, "no more field");
                } catch (java.io.IOException expected) { }
            }
        });
        test("files a frame's fd is sent with that frame only", new Case() {
            @Override public void run() throws Exception {
                final List<String> calls = new ArrayList<String>();
                Ctl.Fds fds = new Ctl.Fds() {
                    @Override public void sendNext(java.io.FileDescriptor fd) { calls.add("next"); }
                    @Override public java.io.FileDescriptor[] received() { return null; }
                    @Override public void close(java.io.FileDescriptor fd) { }
                    @Override public void sendDone() { calls.add("done"); }
                };
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream() {
                    @Override public synchronized void write(byte[] b, int off, int len) { calls.add("write"); super.write(b, off, len); }
                };
                Ctl.Session s = new Ctl.Session(new java.io.ByteArrayInputStream(new byte[0]), out, fds, null);
                Ctl.Header withFd = Ctl.Header.request(1, "import", "name", "a", "fd", true);
                s.send(withFd, new java.io.FileDescriptor());
                s.send(Ctl.Header.request(2, "list-dir", "path", ""), null);
                equal("[next, write, done, write]", calls.toString());
            }
        });
        test("files errno names match the service's", new Case() {
            @Override public void run() {
                equal("EEXIST", Ctl.errnoName(17));
                equal("ENOTDIR", Ctl.errnoName(20));
                equal("EISDIR", Ctl.errnoName(21));
                equal("EFBIG", Ctl.errnoName(27));
                equal("ENOSPC", Ctl.errnoName(28));
                equal("ENAMETOOLONG", Ctl.errnoName(36));
                equal("ELOOP", Ctl.errnoName(40));
                equal("EINVAL", Ctl.errnoName(22));
            }
        });
    }
}
