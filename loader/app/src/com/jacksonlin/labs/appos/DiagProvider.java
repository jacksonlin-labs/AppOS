package com.jacksonlin.labs.appos;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import java.io.FileDescriptor;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.List;

/**
 * M5-15 (docs/12 §14.7): the one way another App reads a diagnostics zip the user chose to
 * share, without AndroidX's FileProvider. Not exported: a reader gets in only through the
 * read grant on the share intent (grantUriPermissions in the Manifest). Read-only, and only
 * files/diag/<name> where name is what Diagnostics writes (appos-diag-<date>-<time>.zip):
 * no other path, no link, nothing to insert, update or delete.
 *
 * At each start of the App's process, zips left from a share more than an hour ago are
 * removed (a receiver reading the zip may be what started the process, so not all of them).
 *
 * M6-16: the guest shares the App's uid, so files/ and files/diag/ are its to rename or
 * replace with a link. What is checked is what is served: files, then diag, then the zip,
 * each opened relative to the one before (through /proc/self/fd/<n>, the openat(2) that
 * android.system.Os lacks), none following a link, and the zip's fd is the one checked
 * and handed out.
 */
public final class DiagProvider extends ContentProvider {
    static final String AUTHORITY = "com.jacksonlin.labs.appos.diag";
    private static final long STALE_MS = 60L * 60 * 1000;

    static Uri uri(String name) {
        return new Uri.Builder().scheme("content").authority(AUTHORITY).appendPath(name).build();
    }

    @Override public boolean onCreate() {
        if (getContext() != null) Diagnostics.clean(getContext().getFilesDir(), STALE_MS);
        return true;
    }

    /** The zip uri names, open read-only and checked to be a regular file; or null. */
    private ParcelFileDescriptor open(Uri uri) {
        if (getContext() == null || uri == null || !AUTHORITY.equals(uri.getAuthority())) return null;
        List<String> path = uri.getPathSegments();
        if (path.size() != 1 || !Diagnostics.NAME.matcher(path.get(0)).matches()) return null;
        java.io.File filesDir = getContext().getFilesDir();
        try (ParcelFileDescriptor files = at(null, filesDir.getPath(), true);
             ParcelFileDescriptor diag = at(files, Diagnostics.dir(filesDir).getName(), true)) {
            return at(diag, path.get(0), false);
        } catch (ErrnoException | IOException | RuntimeException e) {
            // Missing, a link, not a directory or not a file, unreadable: nothing to serve.
            return null;
        }
    }

    /**
     * name, opened read-only in dir (an absolute path when dir is null) without following a
     * link, and checked by its fd to be a directory or a regular file. O_NONBLOCK: a FIFO
     * put in its place must not hold the open.
     */
    private static ParcelFileDescriptor at(ParcelFileDescriptor dir, String name, boolean directory)
            throws ErrnoException, IOException {
        String path = dir == null ? name : "/proc/self/fd/" + dir.getFd() + "/" + name;
        FileDescriptor fd = Os.open(path, OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW
                | OsConstants.O_NONBLOCK | OsConstants.O_CLOEXEC, 0);
        try {
            int mode = Os.fstat(fd).st_mode;
            if (directory ? !OsConstants.S_ISDIR(mode) : !OsConstants.S_ISREG(mode)) {
                throw new ErrnoException("open", directory ? OsConstants.ENOTDIR : OsConstants.EINVAL);
            }
            return ParcelFileDescriptor.dup(fd);
        } finally {
            Os.close(fd);
        }
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read-only");
        ParcelFileDescriptor zip = open(uri);
        if (zip == null) throw new FileNotFoundException("no such diagnostics file");
        return zip;
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        long size;
        try (ParcelFileDescriptor zip = open(uri)) {
            if (zip == null) return null;
            StructStat st = Os.fstat(zip.getFileDescriptor());
            size = st.st_size;
        } catch (ErrnoException | IOException e) {
            return null;
        }
        String[] columns = projection != null ? projection
                : new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor cursor = new MatrixCursor(columns, 1);
        Object[] row = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(columns[i])) row[i] = uri.getLastPathSegment();
            else if (OpenableColumns.SIZE.equals(columns[i])) row[i] = size;
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override public String getType(Uri uri) {
        try (ParcelFileDescriptor zip = open(uri)) {
            return zip != null ? Diagnostics.MIME : null;
        } catch (IOException e) {
            return null;
        }
    }

    @Override public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("read-only");
    }

    @Override public int delete(Uri uri, String selection, String[] args) {
        throw new UnsupportedOperationException("read-only");
    }

    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) {
        throw new UnsupportedOperationException("read-only");
    }
}
