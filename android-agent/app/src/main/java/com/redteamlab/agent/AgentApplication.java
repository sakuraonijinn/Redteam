package com.redteamlab.agent;

import android.app.Application;

/** Installs crash logging for the activity, service and scheduled job. */
public class AgentApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        CrashHandler.install(this);
    }
}
