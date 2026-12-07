package com.redteamlab.agent;

import android.app.job.JobParameters;
import android.app.job.JobService;

/** Periodic check-in job. Work runs off the main thread. */
public class SyncJobService extends JobService {
    @Override
    public boolean onStartJob(JobParameters params) {
        SyncWorker.syncNow(this, new AgentConfig(this), (status, summary) -> {
            try {
                jobFinished(params, false);
            } catch (IllegalStateException ignored) {
                // The job may already have been cancelled by the system.
            }
        });
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
