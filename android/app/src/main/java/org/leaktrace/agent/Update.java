package org.leaktrace.agent;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.os.Build;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import org.json.JSONObject;

/**
 * Installs the newer version that the person's LeakTrace server offers. Android itself refuses a file that another
 * key signed than this app, or that is older. From Android 12 on it asks nobody for an app that updates itself, once
 * the person has allowed it ("Install unknown apps"); otherwise the person confirms each version, from a notification.
 */
public class Update extends BroadcastReceiver {
    private static final String RESULT = "org.leaktrace.agent.UPDATE_RESULT";

    static String version(Context c) {
        try {
            return c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName;
        } catch (PackageManager.NameNotFoundException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Whether the person has allowed this app to install its own updates. */
    static boolean allowed(Context c) {
        return c.getPackageManager().canRequestPackageInstalls();
    }

    /** Called from the background check. Installing ends this app, so never while the person is using it. */
    static void look(Context c) {
        if (MainActivity.open) return;
        JSONObject got = Core.call(c, "update", version(c));
        if (!got.optBoolean("ok")) android.util.Log.w("leaktrace", "no look for an update: " + got.optString("error"));
        if (!got.optBoolean("ok") || got.isNull("value") || MainActivity.open) return;
        try {
            android.util.Log.i("leaktrace", "a newer version is handed to Android");
            install(c, new File(got.optString("value")));
        } catch (IOException | SecurityException e) {       // no room, or not allowed on this phone: tried again later
            android.util.Log.w("leaktrace", "the update could not be installed", e);
        }
    }

    private static void install(Context c, File apk) throws IOException {
        PackageInstaller installer = c.getPackageManager().getPackageInstaller();
        for (PackageInstaller.SessionInfo old : installer.getMySessions()) installer.abandonSession(old.getSessionId());
        PackageInstaller.SessionParams p = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        p.setAppPackageName(c.getPackageName());
        p.setSize(apk.length());
        if (Build.VERSION.SDK_INT >= 31) p.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        int id = installer.createSession(p);
        try (PackageInstaller.Session s = installer.openSession(id)) {
            try (InputStream in = Files.newInputStream(apk.toPath()); OutputStream out = s.openWrite("app", 0, apk.length())) {
                byte[] part = new byte[1 << 16];
                for (int n; (n = in.read(part)) > 0; ) out.write(part, 0, n);
                s.fsync(out);
            }
            // Android fills in the result, so this one intent has to be changeable; it can only reach this class
            Intent result = new Intent(c, Update.class).setAction(RESULT);
            s.commit(PendingIntent.getBroadcast(c, id, result,
                    PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0)).getIntentSender());
        }
    }

    @Override
    public void onReceive(Context c, Intent i) {
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(i.getAction())) {      // go on where the version before ended
            PendingResult later = goAsync();
            new Thread(() -> {
                JSONObject s = Core.call(c, "state", "").optJSONObject("value");
                if (s != null && s.optBoolean("agreed")) CheckJob.start(c);
                later.finish();
            }, "leaktrace-updated").start();
        } else if (RESULT.equals(i.getAction())) {
            int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent ask = i.getParcelableExtra(Intent.EXTRA_INTENT);
                if (ask != null) CheckJob.newVersion(c, ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            } else if (status != PackageInstaller.STATUS_SUCCESS) {
                android.util.Log.w("leaktrace", "Android refused the update: " + i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE));
            }
        }
    }
}
