package com.redteamlab.agent;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.PersistableBundle;

/** Schedules periodic check-ins through JobScheduler. */
public final class SyncScheduler {
    private static final int JOB_ID = 8101;
    private static final long MIN_PERIOD_MS = 15 * 60 * 1000L;

    private SyncScheduler() {
    }

    public static void schedule(Context context, int intervalMinutes) {
        JobScheduler scheduler = (JobScheduler)
                context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) {
            throw new IllegalStateException("JobScheduler unavailable");
        }
        scheduler.cancel(JOB_ID);

        long period = Math.max(MIN_PERIOD_MS, intervalMinutes * 60_000L);
        JobInfo.Builder builder = new JobInfo.Builder(JOB_ID,
                new ComponentName(context, SyncJobService.class))
                .setPeriodic(period)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY);

        PersistableBundle extras = new PersistableBundle();
        extras.putString("device_id", new AgentConfig(context).deviceId());
        builder.setExtras(extras);
        if (Build.VERSION.SDK_INT >= 24) {
            builder.setPersisted(true);
        }
        int result = scheduler.schedule(builder.build());
        if (result != JobScheduler.RESULT_SUCCESS) {
            throw new IllegalStateException("JobScheduler rejected schedule (result=" + result + ")");
        }
    }

    public static void cancel(Context context) {
        JobScheduler scheduler = (JobScheduler)
                context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler != null) scheduler.cancel(JOB_ID);
    }

    public static boolean isScheduled(Context context) {
        JobScheduler scheduler = (JobScheduler)
                context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return false;
        for (JobInfo info : scheduler.getAllPendingJobs()) {
            if (info.getId() == JOB_ID) return true;
        }
        return false;
    }
}
