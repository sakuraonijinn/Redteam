package com.redteamlab.agent;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Collects, queues, and delivers a posture snapshot on a background thread. */
public final class SyncWorker {
    public static final String ACTION_UPDATE = "com.redteamlab.agent.SYNC_UPDATE";
    public static final String EXTRA_STATUS = "status";
    public static final String EXTRA_SUMMARY = "summary";

    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    private SyncWorker() {
    }

    public interface Callback {
        void done(String status, String summary);
    }

    public static void syncNow(Context context, AgentConfig config, Callback callback) {
        final Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            String status;
            String summary = "";
            try {
                if (config.endpoint().isEmpty() || config.token().isEmpty()) {
                    status = "Configure the lab endpoint and token first";
                } else {
                    DeviceCollector.Snapshot snapshot = DeviceCollector.collect(app, config);
                    summary = snapshot.summary;
                    writeSnapshot(app, snapshot.checkin.toString());
                    Outbox.enqueue(app, "/android/checkin", snapshot.checkin);
                    Outbox.enqueue(app, "/android/result", snapshot.result);
                    int delivered = Outbox.drain(app, config);
                    int pending = Outbox.count(app);
                    status = (delivered > 0
                            ? "Delivered " + delivered + " post" + (delivered == 1 ? "" : "s")
                            : "Queued; waiting for endpoint/auth")
                            + " · " + summary + " · pending=" + pending;
                }
            } catch (Exception exc) {
                String message = exc.getMessage();
                status = "Collection failed: "
                        + (message == null || message.isEmpty()
                                ? exc.getClass().getSimpleName() : message);
            }

            config.setLastResult(status, summary);
            Intent update = new Intent(ACTION_UPDATE)
                    .setPackage(app.getPackageName())
                    .putExtra(EXTRA_STATUS, status)
                    .putExtra(EXTRA_SUMMARY, summary);
            app.sendBroadcast(update);
            NotificationHelper.show(app, status);

            if (callback != null) {
                final String finalStatus = status;
                final String finalSummary = summary;
                new Handler(Looper.getMainLooper()).post(() ->
                        callback.done(finalStatus, finalSummary));
            }
        });
    }

    private static void writeSnapshot(Context context, String json) throws Exception {
        File file = new File(context.getFilesDir(), "last-snapshot.json");
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(json.getBytes(StandardCharsets.UTF_8));
            out.flush();
        }
    }
}
