package org.leaktrace.agent;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;
import java.io.File;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The way into the Python code shared with the desktop agent (src/leaktrace/device.py). */
final class Core {
    private Core() {}

    /** Runs one bridge.py action. Never on the main thread: most of them use the network. */
    static JSONObject call(Context c, String what, String arg) {
        try {
            synchronized (Core.class) {
                if (!Python.isStarted()) Python.start(new AndroidPlatform(c.getApplicationContext()));
            }
            String home = new File(c.getNoBackupFilesDir(), "agent").getPath();
            return new JSONObject(Python.getInstance().getModule("bridge").callAttr("run", home, what, arg).toString());
        } catch (Exception e) {     // a fault in the Python code: show it, do not crash in the background
            try {
                return new JSONObject().put("ok", false).put("error", String.valueOf(e.getMessage()));
            } catch (JSONException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    static boolean mayReadFiles(Context c) {
        return Build.VERSION.SDK_INT >= 30 ? Environment.isExternalStorageManager()
                : c.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    /** The only folders this app ever opens. */
    static JSONArray folders(Context c) {
        JSONArray out = new JSONArray();
        if (mayReadFiles(c)) {
            out.put(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS).getPath());
            out.put(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS).getPath());
        }
        return out;
    }
}
