package com.redteamlab.agent;

import android.content.Context;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Comparator;
import java.util.UUID;

/** Durable offline queue. Payloads are written before any network attempt. */
public final class Outbox {
    private static final int MAX_ITEMS = 100;
    private static final int MAX_ATTEMPTS = 20;

    private Outbox() {
    }

    private static File dir(Context context) {
        File dir = new File(context.getFilesDir(), "outbox");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("Cannot create outbox directory");
        }
        return dir;
    }

    public static int count(Context context) {
        File[] files = dir(context).listFiles((d, name) -> name.endsWith(".json"));
        return files == null ? 0 : files.length;
    }

    public static void enqueue(Context context, String path, JSONObject payload) throws Exception {
        File dir = dir(context);
        trim(dir);
        JSONObject envelope = new JSONObject()
                .put("path", path)
                .put("payload", payload)
                .put("created", System.currentTimeMillis())
                .put("attempts", 0);
        File tmp = new File(dir, "q-" + UUID.randomUUID() + ".tmp");
        File finalFile = new File(dir, "q-" + UUID.randomUUID() + ".json");
        write(tmp, envelope.toString());
        if (!tmp.renameTo(finalFile)) {
            throw new IllegalStateException("Cannot commit queued payload");
        }
    }

    /** Returns the number of successfully delivered payloads. */
    public static int drain(Context context, AgentConfig config) {
        File[] files = dir(context).listFiles((d, name) -> name.endsWith(".json"));
        if (files == null || files.length == 0) return 0;
        Arrays.sort(files, Comparator.comparingLong(File::lastModified));

        int delivered = 0;
        for (File file : files) {
            try {
                JSONObject envelope = new JSONObject(read(file));
                String path = envelope.optString("path", "");
                JSONObject payload = envelope.optJSONObject("payload");
                if (path.isEmpty() || payload == null) {
                    delete(file);
                    continue;
                }
                Transport.Result result = Transport.postJson(
                        config.endpoint(), path, config.token(), payload, config.allowCleartext());
                if (result.ok) {
                    delete(file);
                    delivered++;
                    continue;
                }
                int attempts = envelope.optInt("attempts", 0) + 1;
                envelope.put("attempts", attempts);
                if (attempts >= MAX_ATTEMPTS) {
                    delete(file);
                } else {
                    File tmp = new File(file.getParentFile(), file.getName() + ".tmp");
                    write(tmp, envelope.toString());
                    rename(tmp, file);
                    if (!file.setLastModified(System.currentTimeMillis())) {
                        // Ignore: the queue still works without ordering precision.
                    }
                }
            } catch (Exception ignored) {
                // Malformed queue entries are dropped on the next pass.
            }
        }
        return delivered;
    }

    private static void trim(File dir) {
        File[] files = dir.listFiles((d, name) -> name.endsWith(".json"));
        if (files == null || files.length < MAX_ITEMS) return;
        Arrays.sort(files, Comparator.comparingLong(File::lastModified));
        int remove = files.length - MAX_ITEMS + 1;
        for (int i = 0; i < remove; i++) {
            delete(files[i]);
        }
    }

    private static void write(File file, String text) throws Exception {
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
        }
    }

    private static String read(File file) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
            }
        }
        return sb.toString();
    }

    private static void rename(File from, File to) throws Exception {
        if (to.exists() && !delete(to)) {
            throw new IllegalStateException("Cannot replace queued payload");
        }
        if (!from.renameTo(to)) {
            throw new IllegalStateException("Cannot update queued payload");
        }
    }

    private static boolean delete(File file) {
        return !file.exists() || file.delete();
    }
}
