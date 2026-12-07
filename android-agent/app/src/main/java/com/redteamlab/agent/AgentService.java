package com.redteamlab.agent;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Foreground service for immediate check-ins and periodic scheduling. */
public class AgentService extends Service {
    public static final String ACTION_SYNC_NOW =
            "com.redteamlab.agent.ACTION_SYNC_NOW";

    @Override
    public void onCreate() {
        super.onCreate();
        startForeground(NotificationHelper.NOTIFICATION_ID,
                NotificationHelper.build(this, "Agent active"));
        AgentConfig config = new AgentConfig(this);
        SyncScheduler.schedule(this, config.intervalMinutes());
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        AgentConfig config = new AgentConfig(this);
        SyncWorker.syncNow(this, config, (status, summary) ->
                NotificationHelper.show(this, status));
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        NotificationHelper.clear(this);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
