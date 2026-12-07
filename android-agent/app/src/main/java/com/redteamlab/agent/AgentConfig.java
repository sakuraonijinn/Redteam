package com.redteamlab.agent;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.UUID;

/** Local-only configuration for the agent. Never logged or backed up. */
public final class AgentConfig {
    private static final String PREFS = "redteam_agent";
    private static final String AGENT_VERSION = "0.1.4";

    private final SharedPreferences prefs;

    public AgentConfig(Context context) {
        prefs = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static String version() {
        return AGENT_VERSION;
    }

    public String endpoint() {
        return prefs.getString("endpoint", "").trim();
    }

    public String token() {
        return prefs.getString("token", "").trim();
    }

    public String deviceId() {
        String id = prefs.getString("device_id", "").trim();
        if (id.isEmpty()) {
            id = "rtl-" + UUID.randomUUID().toString();
            prefs.edit().putString("device_id", id).apply();
        }
        return id;
    }

    public void regenerateDeviceId() {
        prefs.edit().putString("device_id", "rtl-" + UUID.randomUUID().toString()).apply();
    }

    public int intervalMinutes() {
        int value;
        try {
            value = Integer.parseInt(prefs.getString("interval_minutes", "15").trim());
        } catch (Exception ignored) {
            value = 15;
        }
        return Math.max(1, Math.min(1440, value));
    }

    public String engagementId() {
        return prefs.getString("engagement_id", "").trim();
    }

    public boolean collectApps() {
        return prefs.getBoolean("collect_apps", true);
    }

    public boolean collectNetwork() {
        return prefs.getBoolean("collect_network", true);
    }

    public boolean collectSecurity() {
        return prefs.getBoolean("collect_security", true);
    }

    public boolean allowCleartext() {
        return prefs.getBoolean("allow_cleartext", false);
    }

    public boolean autoStart() {
        return prefs.getBoolean("auto_start", true);
    }

    public int maxApps() {
        return 300;
    }

    public String lastStatus() {
        return prefs.getString("last_status", "Not checked in yet");
    }

    public String lastSync() {
        return prefs.getString("last_sync", "");
    }

    public String lastSummary() {
        return prefs.getString("last_summary", "");
    }

    public void setLastResult(String status, String summary) {
        prefs.edit()
                .putString("last_status", status)
                .putString("last_summary", summary)
                .putString("last_sync", Long.toString(System.currentTimeMillis()))
                .apply();
    }

    public void save(String endpoint, String token, String deviceId, int intervalMinutes,
                     String engagementId, boolean apps, boolean network, boolean security,
                     boolean cleartext, boolean autoStart) {
        prefs.edit()
                .putString("endpoint", endpoint.trim())
                .putString("token", token.trim())
                .putString("device_id", deviceId.trim())
                .putString("interval_minutes", Integer.toString(intervalMinutes))
                .putString("engagement_id", engagementId.trim())
                .putBoolean("collect_apps", apps)
                .putBoolean("collect_network", network)
                .putBoolean("collect_security", security)
                .putBoolean("allow_cleartext", cleartext)
                .putBoolean("auto_start", autoStart)
                .apply();
    }
}
