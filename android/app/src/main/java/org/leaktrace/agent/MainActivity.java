package org.leaktrace.agent;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Rect;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.text.format.DateUtils;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONException;
import org.json.JSONObject;

/** Enrolment, the notice, what the app does and has recorded, and the way out. */
public class MainActivity extends Activity {
    private interface Then { void run(Object value) throws JSONException; }

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable tick = this::refresh;
    private LinearLayout page;
    private TextView message;
    private AlertDialog dialog;
    private String shown = "";
    private boolean newCode;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        page.setPadding(pad, pad, pad, pad);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(page);
        setContentView(scroll);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override
    protected void onPause() {
        super.onPause();
        main.removeCallbacks(tick);
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    /** Runs a bridge.py action off the main thread; an error goes to the message line. */
    private void ask(String what, String arg, Then then) {
        if (worker.isShutdown()) return;
        worker.execute(() -> {
            JSONObject got = Core.call(this, what, arg);
            main.post(() -> {
                if (isDestroyed()) return;
                try {
                    if (got.getBoolean("ok")) then.run(got.opt("value"));
                    else say(got.optString("error"));
                } catch (JSONException e) {
                    say(e.toString());
                }
            });
        });
    }

    private void refresh() {
        main.removeCallbacks(tick);
        ask("state", "", v -> {
            JSONObject s = (JSONObject) v;
            if (!s.getBoolean("enrolled") || newCode) showCode();
            else if (!s.getBoolean("agreed")) {
                showStopped();
                JSONObject now = s.optJSONObject("status");
                if (now != null && now.optString("state").equals("notice changed")) ask("notice", "", n -> showNotice((JSONObject) n));
            }
            else if (!Core.mayReadFiles(this)) showPermission();
            else showStatus(s);
        });
    }

    // --- pages; each is built once and stays until another one replaces it ---
    private boolean begin(String name, String title) {
        if (shown.equals(name)) return false;
        shown = name;
        page.removeAllViews();
        text(title).setTextSize(22);
        return true;
    }

    private TextView text(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(16);
        t.setPadding(0, 0, 0, 24);
        page.addView(t);
        return t;
    }

    private void button(String label, Runnable onClick) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(v -> {
            // on a small screen the keyboard would cover the message that follows
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(v.getWindowToken(), 0);
            say("");
            onClick.run();
        });
        page.addView(b);
    }

    private void say(String s) {
        if (message == null) return;
        message.setText(s);
        if (!s.isEmpty()) message.post(() -> message.requestRectangleOnScreen(new Rect(0, 0, message.getWidth(), message.getHeight())));
    }

    private void showCode() {
        if (!begin("code", "Connect this phone")) return;
        text("Paste the enrolment code your administrator gave you. You will read the terms and privacy notice next. "
                + "Nothing is checked or recorded before you agree to it.");
        EditText code = new EditText(this);
        code.setHint("Enrolment code");
        code.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        code.setMaxLines(5);
        page.addView(code);
        button("Continue", () -> {
            say("Connecting…");
            ask("enrol", code.getText().toString(), v -> { say(""); newCode = false; showNotice((JSONObject) v); });
        });
        message = text("");
    }

    /** The pop-up: it stays until one of the two answers is pressed. */
    private void showNotice(JSONObject n) throws JSONException {
        if (dialog != null && dialog.isShowing()) return;
        String version = n.getString("version");
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        TextView body = new TextView(this);
        body.setText(n.getString("text"));
        body.setTextSize(16);
        body.setPadding(pad, pad / 2, pad, pad / 2);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        dialog = new AlertDialog.Builder(this).setTitle(n.getString("title")).setView(box).setCancelable(false).create();
        answer(box, n.getString("decline"), () -> stop("declined"));
        answer(box, n.getString("agree"), () -> ask("agree", version, v -> {
            CheckJob.start(this);
            if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
            refresh();
        }));
        dialog.show();
    }

    /** Both answers look the same and are always whole: a dialog's own buttons are cut off on a narrow screen. */
    private void answer(LinearLayout box, String label, Runnable then) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setSingleLine(true);
        b.setOnClickListener(v -> { dialog.dismiss(); then.run(); });
        box.addView(b);
    }

    private void stop(String answer) {
        CheckJob.stop(this);
        ask("stop", answer, told -> {
            refresh();
            if (!Boolean.TRUE.equals(told)) {
                main.postDelayed(() -> say("The server could not be reached. It is told the next time you read the notice here."), 500);
            }
        });
    }

    private void showStopped() {
        CheckJob.stop(this);
        if (!begin("stopped", "LeakTrace is not running")) return;
        text("Nothing on this phone is checked or recorded. You can uninstall the app now.");
        text("What was recorded before is kept for the time in the notice, unless you ask for it to be erased.");
        button("Read the notice again", () -> ask("notice", "", v -> showNotice((JSONObject) v)));
        mine();
        button("Use another code", () -> { newCode = true; refresh(); });
        message = text("");
    }

    private void showPermission() {
        if (!begin("permission", "One more step")) return;
        text("Android asks separately before an app may read files in Download and Documents. The permission is called "
                + "\"All files access\". LeakTrace opens only those two folders.");
        button("Allow access to files", () -> {
            if (Build.VERSION.SDK_INT >= 30) {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName())));
            } else {
                requestPermissions(new String[] {Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
            }
        });
        button("Stop and withdraw", () -> stop("withdrawn"));
        message = text("");
    }

    private TextView state;

    private void showStatus(JSONObject s) {
        if (begin("status", "LeakTrace is active")) {
            text("For: " + s.optString("for") + "\nFolders: Download, Documents");
            state = text("");
            String notice = s.optString("notice");
            button("Check now", () -> { CheckJob.now(this); say("A check was asked for. The state above changes when it ends."); });
            button("Read the notice", () -> read("Terms and privacy notice", notice));
            mine();
            button("Stop and withdraw", () -> stop("withdrawn"));
            message = text("");
            CheckJob.start(this);
        }
        JSONObject now = s.optJSONObject("status"), last = now == null ? null : now.optJSONObject("last");
        long at = now == null ? 0 : now.optLong("at");
        state.setText("State: " + (now == null ? "" : now.optString("state", "waiting for the first check"))
                + "\nLast check: " + (at == 0 ? "not yet" : DateUtils.formatDateTime(this, at * 1000, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME))
                + "\nFiles read in the last check: " + (last == null ? 0 : last.optInt("read"))
                + "\nMatching files reported so far: " + (now == null ? 0 : now.optInt("found"))
                + (now != null && !now.optString("why").isEmpty() ? "\n" + now.optString("why") : ""));
        main.postDelayed(tick, 2000);
    }

    private void mine() {
        button("See my data", () -> ask("data", "", v -> read("What is recorded about you", String.valueOf(v))));
        button("Ask for erasure", () -> ask("erase", "", v -> say("Your request was sent. The answer appears under \"See my data\".")));
    }

    private void read(String title, String body) {
        new AlertDialog.Builder(this).setTitle(title).setMessage(body).setPositiveButton("Close", null)
                .setNeutralButton("Share a copy", (d, w) -> startActivity(Intent.createChooser(
                        new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, body), title))).show();
    }
}
