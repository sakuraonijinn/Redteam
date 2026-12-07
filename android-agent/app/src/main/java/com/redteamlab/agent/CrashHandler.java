package com.redteamlab.agent;

import android.Manifest;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Writes a shareable crash report before letting Android kill the app. */
public final class CrashHandler implements Thread.UncaughtExceptionHandler {
    private final Context app;
    private final Thread.UncaughtExceptionHandler previous;

    private CrashHandler(Context context, Thread.UncaughtExceptionHandler previous) {
        this.app = context.getApplicationContext();
        this.previous = previous;
    }

    public static void install(Context context) {
        Thread.UncaughtExceptionHandler current =
                Thread.getDefaultUncaughtExceptionHandler();
        if (current instanceof CrashHandler) return;
        Thread.setDefaultUncaughtExceptionHandler(new CrashHandler(context, current));
    }

    @Override
    public void uncaughtException(Thread thread, Throwable throwable) {
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
        StringWriter sw = new StringWriter();
        try (PrintWriter out = new PrintWriter(sw)) {
            out.println("Redteam Agent crash");
            out.println("Time: " + stamp);
            out.println("Agent: " + AgentConfig.version());
            out.println("Thread: " + thread.getName());
            out.println();
            throwable.printStackTrace(out);
        }
        String report = sw.toString();
        write(new File(app.getFilesDir(), "crash-" + stamp + ".txt"), report);

        File docs = app.getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
        if (docs != null && (docs.exists() || docs.mkdirs())) {
            write(new File(docs, "redteam-crash-" + stamp + ".txt"), report);
        }
        saveToDownloads(stamp, report);

        try {
            NotificationHelper.show(app, "Crashed — crash log saved to Downloads");
        } catch (Exception ignored) {
            // Never let the handler throw while preserving the original crash.
        }
        if (previous != null) previous.uncaughtException(thread, throwable);
    }

    private void saveToDownloads(String stamp, String report) {
        String name = "redteam-crash-" + stamp + ".txt";
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS);
                Uri uri = app.getContentResolver().insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri != null) {
                    try (OutputStream out = app.getContentResolver().openOutputStream(uri)) {
                        if (out != null) {
                            out.write(report.getBytes("UTF-8"));
                            out.flush();
                        }
                    }
                }
            } catch (Exception ignored) {
                // Fall through to the private copy if MediaStore is unavailable.
            }
            return;
        }
        if (app.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED) {
            File dir = Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOWNLOADS);
            if (dir != null && (dir.exists() || dir.mkdirs())) {
                write(new File(dir, name), report);
            }
        }
    }

    private static void write(File file, String text) {
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes("UTF-8"));
            out.flush();
        } catch (Exception ignored) {
            // The original crash is more important than log-writing failures.
        }
    }
}
