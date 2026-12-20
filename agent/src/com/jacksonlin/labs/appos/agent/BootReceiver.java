package com.jacksonlin.labs.appos.agent;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** docs/12 §5.2: (LOCKED_)BOOT_COMPLETED starts the service on each later boot. The App also
 * starts it explicitly after its boot-time version check, so either one is enough. */
public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        Log.i(AgentService.TAG, "boot receiver " + intent.getAction());
        context.startForegroundService(new Intent(context, AgentService.class));
    }
}
