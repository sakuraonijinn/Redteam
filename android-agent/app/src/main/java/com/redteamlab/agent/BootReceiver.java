package com.redteamlab.agent;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

/** Re-arms the scheduled job after boot. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        AgentConfig config = new AgentConfig(context);
        if (!config.autoStart()) return;
        // Schedule the job only. Starting a foreground service from BOOT_COMPLETED
        // is restricted on modern Android and was a crash source on some ROMs.
        try {
            SyncScheduler.schedule(context, config.intervalMinutes());
        } catch (Exception ignored) {
            // A ROM may reject job scheduling at boot; the user can enable it in the app.
        }
    }
}
