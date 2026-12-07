package com.redteamlab.agent;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int PERMISSION_REQUEST = 31;
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();

    private AgentConfig config;
    private EditText endpoint;
    private EditText token;
    private EditText deviceId;
    private EditText interval;
    private EditText engagement;
    private CheckBox apps;
    private CheckBox network;
    private CheckBox security;
    private CheckBox cleartext;
    private CheckBox autoStart;
    private TextView status;
    private TextView pending;
    private TextView build;

    private final BroadcastReceiver updateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!SyncWorker.ACTION_UPDATE.equals(intent.getAction())) return;
            String text = intent.getStringExtra(SyncWorker.EXTRA_STATUS);
            if (text != null) status.setText("Status: " + text);
            refresh();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        config = new AgentConfig(this);

        endpoint = findViewById(R.id.editEndpoint);
        token = findViewById(R.id.editToken);
        deviceId = findViewById(R.id.editDeviceId);
        interval = findViewById(R.id.editInterval);
        engagement = findViewById(R.id.editEngagement);
        apps = findViewById(R.id.checkApps);
        network = findViewById(R.id.checkNetwork);
        security = findViewById(R.id.checkSecurity);
        cleartext = findViewById(R.id.checkPlaintext);
        autoStart = findViewById(R.id.checkAuto);
        status = findViewById(R.id.textStatus);
        pending = findViewById(R.id.textPending);
        build = findViewById(R.id.textBuild);

        load();
        requestRuntimePermissions();

        findViewById(R.id.buttonSave).setOnClickListener(v -> {
            save();
            Toast.makeText(this, "Configuration saved", Toast.LENGTH_SHORT).show();
            refresh();
        });

        findViewById(R.id.buttonRegen).setOnClickListener(v -> {
            config.regenerateDeviceId();
            deviceId.setText(config.deviceId());
            Toast.makeText(this, "New device id generated", Toast.LENGTH_SHORT).show();
        });

        findViewById(R.id.buttonTest).setOnClickListener(v -> {
            if (!saveAndValidate()) return;
            status.setText("Status: testing endpoint…");
            AgentConfig current = new AgentConfig(this);
            IO.execute(() -> {
                Transport.Result result = Transport.getHealth(
                        current.endpoint(), current.token(), current.allowCleartext());
                String text = "Endpoint " + result.describe()
                        + (result.body.isEmpty() ? "" : " · " + truncate(result.body, 120));
                runOnUiThread(() -> status.setText("Status: " + text));
            });
        });

        findViewById(R.id.buttonSync).setOnClickListener(v -> {
            if (!saveAndValidate()) return;
            status.setText("Status: collecting…");
            SyncWorker.syncNow(this, new AgentConfig(this), (text, summary) ->
                    status.setText("Status: " + text));
        });

        findViewById(R.id.buttonStart).setOnClickListener(v -> {
            if (!saveAndValidate()) return;
            AgentConfig current = new AgentConfig(this);
            String scheduleError = null;
            try {
                SyncScheduler.schedule(this, current.intervalMinutes());
            } catch (Exception exc) {
                String message = exc.getMessage();
                scheduleError = message == null || message.isEmpty()
                        ? exc.getClass().getSimpleName() : message;
            }
            if (scheduleError != null) {
                final String err = scheduleError;
                status.setText("Status: schedule failed: " + err + " (running one sync now)...");
                SyncWorker.syncNow(this, current, (text, summary) ->
                        status.setText("Status: schedule failed: " + err + " | " + text));
                Toast.makeText(this, "Schedule failed; running manual sync", Toast.LENGTH_LONG).show();
            } else {
                status.setText("Status: scheduled check-ins enabled; syncing now…");
                SyncWorker.syncNow(this, current, (text, summary) ->
                        status.setText("Status: " + text));
                Toast.makeText(this, "Scheduled check-ins enabled", Toast.LENGTH_SHORT).show();
            }
        });

        findViewById(R.id.buttonStop).setOnClickListener(v -> {
            stopService(new Intent(this, AgentService.class));
            SyncScheduler.cancel(this);
            Toast.makeText(this, "Agent stopped and schedule cancelled", Toast.LENGTH_SHORT).show();
            refresh();
        });

        findViewById(R.id.buttonExport).setOnClickListener(v -> exportLastPayload());
    }

    @Override
    protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter(SyncWorker.ACTION_UPDATE);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(updateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(updateReceiver, filter);
        }
        refresh();
    }

    @Override
    protected void onStop() {
        try {
            unregisterReceiver(updateReceiver);
        } catch (IllegalArgumentException ignored) {
            // Receiver was already unregistered.
        }
        super.onStop();
    }

    private void load() {
        endpoint.setText(config.endpoint());
        token.setText(config.token());
        deviceId.setText(config.deviceId());
        interval.setText(Integer.toString(config.intervalMinutes()));
        engagement.setText(config.engagementId());
        apps.setChecked(config.collectApps());
        network.setChecked(config.collectNetwork());
        security.setChecked(config.collectSecurity());
        cleartext.setChecked(config.allowCleartext());
        autoStart.setChecked(config.autoStart());
    }

    private void save() {
        int minutes;
        try {
            minutes = Integer.parseInt(interval.getText().toString().trim());
        } catch (Exception ignored) {
            minutes = 15;
        }
        minutes = Math.max(1, Math.min(1440, minutes));
        interval.setText(Integer.toString(minutes));
        config.save(
                endpoint.getText().toString(),
                token.getText().toString(),
                deviceId.getText().toString().isEmpty()
                        ? config.deviceId() : deviceId.getText().toString(),
                minutes,
                engagement.getText().toString(),
                apps.isChecked(),
                network.isChecked(),
                security.isChecked(),
                cleartext.isChecked(),
                autoStart.isChecked());
        config = new AgentConfig(this);
    }

    private boolean saveAndValidate() {
        save();
        if (config.endpoint().isEmpty()) {
            Toast.makeText(this, "Set the lab endpoint first", Toast.LENGTH_LONG).show();
            return false;
        }
        if (config.token().isEmpty()) {
            Toast.makeText(this, "Paste the bearer token from make token", Toast.LENGTH_LONG).show();
            return false;
        }
        return true;
    }

    private void refresh() {
        AgentConfig current = new AgentConfig(this);
        status.setText("Status: " + current.lastStatus());
        pending.setText("Pending posts: " + Outbox.count(this)
                + (SyncScheduler.isScheduled(this) ? " · scheduled" : " · not scheduled"));
        build.setText("redteam-lab agent " + AgentConfig.version()
                + " · endpoint " + (current.endpoint().isEmpty() ? "unset" : current.endpoint()));
    }

    private void requestRuntimePermissions() {
        List<String> needed = new ArrayList<>();
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION);
        }
        if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE)
                != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.READ_PHONE_STATE);
        }
        if (Build.VERSION.SDK_INT <= 28
                && checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.WRITE_EXTERNAL_STORAGE);
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        if (!needed.isEmpty()) {
            requestPermissions(needed.toArray(new String[0]), PERMISSION_REQUEST);
        }
    }

    private void exportLastPayload() {
        File source = new File(getFilesDir(), "last-snapshot.json");
        if (!source.isFile()) {
            Toast.makeText(this, "Run a sync first", Toast.LENGTH_SHORT).show();
            return;
        }
        File dir = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
        if (dir == null || (!dir.exists() && !dir.mkdirs())) {
            Toast.makeText(this, "Documents folder is unavailable", Toast.LENGTH_SHORT).show();
            return;
        }
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
        File target = new File(dir, "redteam-snapshot-" + stamp + ".json");
        try {
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            try (java.io.FileInputStream in = new java.io.FileInputStream(source)) {
                byte[] chunk = new byte[8192];
                int read;
                while ((read = in.read(chunk)) != -1) {
                    buffer.write(chunk, 0, read);
                }
            }
            try (FileOutputStream out = new FileOutputStream(target, false)) {
                buffer.writeTo(out);
            }
            Toast.makeText(this, "Exported to " + target.getAbsolutePath(), Toast.LENGTH_LONG).show();
        } catch (Exception exc) {
            Toast.makeText(this, "Export failed: " + exc.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private static String truncate(String text, int limit) {
        return text.length() <= limit ? text : text.substring(0, limit) + "…";
    }
}
