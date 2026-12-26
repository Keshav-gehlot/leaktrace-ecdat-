package org.leaktrace.agent;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The background check: about once an hour, also after a restart, and when the person presses "Check now". */
public class CheckJob extends JobService {
    static final int HOURLY = 1, NOW = 2;
    private static final int ACTIVE = 1, NEW_NOTICE = 2, NO_ACCESS = 3, NEW_MAIL = 4, NEW_VERSION = 5, NEW_DOCUMENTS = 6, SERVER = 7;
    private static final Object ONE_AT_A_TIME = new Object();

    static void start(Context c) {
        c.getSystemService(NotificationManager.class).cancel(NO_ACCESS);
        ComponentName me = new ComponentName(c, CheckJob.class);
        c.getSystemService(JobScheduler.class).schedule(new JobInfo.Builder(HOURLY, me)
                .setPeriodic(60 * 60 * 1000L).setPersisted(true)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setRequiresBatteryNotLow(true).build());
        note(c, ACTIVE, "LeakTrace is active", "It checks Download and Documents for copies of protected documents.", true);
    }

    static void now(Context c) {
        c.getSystemService(JobScheduler.class).schedule(new JobInfo.Builder(NOW, new ComponentName(c, CheckJob.class))
                .setMinimumLatency(0).setOverrideDeadline(0).build());
    }

    static void mailSeen(Context c) {
        c.getSystemService(NotificationManager.class).cancel(NEW_MAIL);
    }

    /** Mail, documents, or a server that does not fit; each is told once (device.py) and names nobody, because a locked phone shows it too. */
    private static void news(Context c, JSONArray all) throws JSONException {
        for (int i = 0; all != null && i < all.length(); i++) {
            JSONArray n = all.getJSONArray(i);
            note(c, n.getString(0).equals("mail") ? NEW_MAIL : n.getString(0).equals("documents") ? NEW_DOCUMENTS : SERVER, n.getString(1), n.getString(2), false);
        }
    }

    static void newVersion(Context c, Intent ask) {
        PendingIntent tap = PendingIntent.getActivity(c, 1, ask, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        note(c, NEW_VERSION, "A new version of LeakTrace is ready", "Tap to install it. Your answers and settings stay.", false, tap);
    }

    static void stop(Context c) {
        c.getSystemService(JobScheduler.class).cancelAll();
        c.getSystemService(NotificationManager.class).cancelAll();
    }

    @Override
    public boolean onStartJob(JobParameters p) {
        new Thread(() -> {
            synchronized (ONE_AT_A_TIME) {
                String state = "";
                try {
                    JSONObject arg = new JSONObject().put("roots", Core.folders(this)).put("now", p.getJobId() == NOW);
                    JSONObject got = Core.call(this, "check", arg.toString());
                    if (got.getBoolean("ok")) {
                        state = got.getJSONObject("value").optString("state");
                        news(this, got.getJSONObject("value").optJSONArray("news"));
                    }
                } catch (JSONException e) {
                    throw new IllegalStateException(e);
                }
                if (state.equals("notice changed")) {
                    stop(this);
                    note(this, NEW_NOTICE, "The privacy notice has changed", "LeakTrace checks nothing until you have read it. Tap to read.", false);
                } else if (state.equals("stopped") || state.equals("removed by the organisation")) {
                    stop(this);
                } else if (!Core.mayReadFiles(this)) {      // taken away, or lost when the phone went off
                    note(this, NO_ACCESS, "LeakTrace cannot read any file", "It may no longer read Download and Documents. Tap to allow it again.", false);
                } else if (state.isEmpty()) {       // the check broke off: do not claim that everything was looked at
                    note(this, ACTIVE, "The last LeakTrace check did not finish", "It tries again within about an hour. Tap to see more.", true);
                } else {
                    note(this, ACTIVE, "LeakTrace is active", "It checks Download and Documents for copies of protected documents.", true);
                }
                if (!state.isEmpty() && !state.equals("stopped") && !state.equals("removed by the organisation")) Update.look(this);
            }
            jobFinished(p, false);
        }, "leaktrace-check").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters p) {
        return false;       // the next hourly run goes on where this one ended
    }

    private static void note(Context c, int id, String title, String text, boolean standing) {
        note(c, id, title, text, standing, PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
    }

    private static void note(Context c, int id, String title, String text, boolean standing, PendingIntent open) {
        NotificationManager m = c.getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel("state", "LeakTrace state",
                standing ? NotificationManager.IMPORTANCE_LOW : NotificationManager.IMPORTANCE_DEFAULT));
        m.notify(id, new Notification.Builder(c, "state").setSmallIcon(R.drawable.note).setColor(c.getColor(R.color.fill)).setContentTitle(title)
                .setContentText(text).setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(open).setOngoing(standing).setAutoCancel(!standing).build());
    }
}
