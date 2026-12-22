package org.leaktrace.agent;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Rect;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.InputType;
import android.text.format.DateUtils;
import android.text.format.Formatter;
import android.view.Gravity;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Enrolment, the notice, what the app does and has recorded, LeakTrace's own mail, and the way out. */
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
        clean();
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
            if (shown.startsWith("mail") && s.getBoolean("agreed")) return;      // back from the file picker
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

    private Button button(String label, Runnable onClick) {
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
        return b;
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
            mail = button("Mail", () -> showMail("inbox", null));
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
        int unread = now == null ? 0 : now.optInt("unread");
        mail.setText(unread == 0 ? "Mail" : "Mail (" + unread + " new)");
        main.postDelayed(tick, 2000);
    }

    // --- LeakTrace's own mail ---
    private static final int ATTACH = 2, SAVE = 3;
    private static final long MOST = 23L << 20;         // as in device.py
    private final List<File> attached = new ArrayList<>();
    private Button mail;
    private String box = "inbox";
    private File fetched;           // a saved file waits here until the person has said where it goes
    private Runnable listAttached = () -> { };

    private void mailPage(String name, String title) {
        main.removeCallbacks(tick);
        shown = "";
        begin("mail " + name, title);
    }

    /** Decrypted copies never stay in the app: not after sending or saving, and not after a crash. */
    private void clean() {
        attached.clear();
        File[] left = new File(getCacheDir(), "mail").listFiles();
        if (left != null) for (File f : left) f.delete();
    }

    private File room(String name) {
        File dir = new File(getCacheDir(), "mail");
        dir.mkdirs();
        return new File(dir, name);
    }

    private static String when(MainActivity a, JSONObject m) {
        return DateUtils.formatDateTime(a, m.optLong("at") * 1000, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME);
    }

    private static String people(JSONArray ps, boolean addresses) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < ps.length(); i++) {
            JSONObject p = ps.optJSONObject(i);
            out.append(i == 0 ? "" : ", ").append(p.optString("name"));
            if (addresses) out.append(" <").append(p.optString("address")).append(">");
        }
        return out.toString();
    }

    private void showMail(String which, Long before) {
        box = which;
        boolean inbox = which.equals("inbox");
        mailPage("list", inbox ? "Inbox" : "Sent");
        button("Write a message", () -> write("", ""));
        button(inbox ? "Show sent messages" : "Show inbox", () -> showMail(inbox ? "sent" : "inbox", null));
        message = text("Fetching…");
        CheckJob.mailSeen(this);
        String here = shown;
        ask("mail", which + (before == null ? "" : "&before=" + before), v -> {
            if (!shown.equals(here) || !box.equals(which)) return;
            JSONObject got = (JSONObject) v;
            JSONArray all = got.getJSONArray("messages");
            message.setText("Your address: " + got.getString("address") + ". It works only inside LeakTrace." + (all.length() == 0 ? "\nNo messages." : ""));
            for (int i = 0; i < all.length(); i++) {
                JSONObject m = all.getJSONObject(i);
                String who = inbox ? m.getJSONObject("from").getString("name") : people(m.getJSONArray("to"), false);
                int files = m.getJSONArray("files").length();
                Button b = button((m.getBoolean("unread") ? "New: " : "") + subject(m) + "\n" + who + ", " + when(this, m)
                        + (files == 0 ? "" : ", " + files + (files == 1 ? " file" : " files")), () -> open(m.optInt("id")));
                b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            }
            if (all.length() == 100) button("Older messages", () -> showMail(which, all.optJSONObject(99).optLong("id")));
            button("Back", this::home);
        });
    }

    private static String subject(JSONObject m) {
        return m.optString("subject").isEmpty() ? "(no subject)" : m.optString("subject");
    }

    private void home() {
        clean();
        shown = "";
        refresh();
    }

    private void open(int id) {
        say("Fetching…");
        ask("mail_read", String.valueOf(id), v -> {
            JSONObject m = (JSONObject) v, from = m.getJSONObject("from");
            mailPage("message", subject(m));
            text("From: " + people(new JSONArray().put(from), true) + "\nTo: " + people(m.getJSONArray("to"), true) + "\nSent: " + when(this, m));
            text(m.getString("text")).setTextIsSelectable(true);
            JSONArray files = m.getJSONArray("files");
            for (int i = 0; i < files.length(); i++) {
                JSONObject f = files.getJSONObject(i);
                button("Save " + f.getString("name") + " (" + Formatter.formatShortFileSize(this, f.getLong("size")) + ")", () -> fetch(id, f.optInt("n")));
                if (f.getBoolean("protected")) text("Holds a protected document. Saving it is recorded like opening the document.");
                if (!f.getString("note").isEmpty()) text("Not checked for protected documents: " + f.getString("note") + ".");
            }
            message = text("");
            String re = m.getString("subject");
            button("Reply", () -> write(from.optString("address"), re.toLowerCase().startsWith("re:") ? re : "Re: " + re));
            button("Delete", () -> new AlertDialog.Builder(this).setMessage("Delete this message from your mail?").setNegativeButton("Keep", null)
                    .setPositiveButton("Delete", (d, w) -> ask("mail_delete", String.valueOf(id), x -> showMail(box, null))).show());
            button("Back", () -> showMail(box, null));
        });
    }

    private void write(String to, String subject) {
        mailPage("write", "Write a message");
        clean();
        EditText names = field("To, separated by commas", to, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        button("Add from the address book", () -> ask("people", "", v -> {
            JSONArray all = (JSONArray) v;
            String[] labels = new String[all.length()];
            for (int i = 0; i < labels.length; i++) labels[i] = people(new JSONArray().put(all.getJSONObject(i)), true);
            new AlertDialog.Builder(this).setTitle("Address book").setItems(labels, (d, i) -> {
                String have = names.getText().toString().trim(), one = all.optJSONObject(i).optString("address");
                if (!have.contains(one)) names.setText(have.isEmpty() ? one : have.replaceAll(",\\s*$", "") + ", " + one);
            }).show();
        }));
        EditText about = field("Subject", subject, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        EditText body = field("Message", "", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        body.setMinLines(4);
        body.setGravity(Gravity.TOP);
        button("Attach files", () -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true), ATTACH));
        TextView files = text("No files attached");
        listAttached = () -> {
            StringBuilder s = new StringBuilder(attached.isEmpty() ? "No files attached" : "Attached:");
            for (File f : attached) s.append("\n").append(f.getName().substring(f.getName().indexOf(' ') + 1));
            files.setText(s);
        };
        button("Remove the files", () -> { clean(); listAttached.run(); });
        message = text("");
        Button[] send = new Button[1];
        send[0] = button("Send", () -> {
            try {
                JSONArray paths = new JSONArray();
                for (File f : attached) paths.put(f.getPath());
                JSONObject arg = new JSONObject().put("to", names.getText().toString()).put("subject", about.getText().toString())
                        .put("text", body.getText().toString().trim()).put("files", paths);
                say("Checking and sending…");
                send[0].setEnabled(false);
                worker.execute(() -> {
                    JSONObject got = Core.call(this, "mail_send", arg.toString());
                    main.post(() -> {
                        if (isDestroyed()) return;
                        send[0].setEnabled(true);
                        if (!got.optBoolean("ok")) { say(got.optString("error")); return; }     // what was written stays
                        clean();
                        showMail("sent", null);
                    });
                });
            } catch (JSONException e) {
                say(e.toString());
            }
        });
        button("Cancel", () -> { clean(); showMail("inbox", null); });
    }

    private EditText field(String hint, String value, int type) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(type);
        e.setText(value);
        page.addView(e);
        return e;
    }

    private void fetch(int id, int n) {
        try {
            fetched = room("fetched");
            say("Fetching…");
            ask("mail_file", new JSONObject().put("id", id).put("n", n).put("path", fetched.getPath()).toString(), name -> {
                say("");
                startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, String.valueOf(name))
                        .putExtra(DocumentsContract.EXTRA_INITIAL_URI, Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload")), SAVE);
            });
        } catch (JSONException e) {
            say(e.toString());
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == ATTACH && result == RESULT_OK && data != null) {
            List<Uri> chosen = new ArrayList<>();
            if (data.getClipData() != null) for (int i = 0; i < data.getClipData().getItemCount(); i++) chosen.add(data.getClipData().getItemAt(i).getUri());
            else if (data.getData() != null) chosen.add(data.getData());
            worker.execute(() -> take(chosen));
        } else if (request == SAVE) {
            File from = fetched;
            Uri to = result == RESULT_OK && data != null ? data.getData() : null;
            worker.execute(() -> {
                String said = "The file was not saved.";
                if (to != null && from != null && from.exists()) {
                    try (InputStream in = new FileInputStream(from); OutputStream out = getContentResolver().openOutputStream(to, "wt")) {
                        copy(in, out, Long.MAX_VALUE);
                        said = "Saved.";
                    } catch (IOException | SecurityException e) {
                        said = "The file could not be saved: " + e.getMessage();
                    }
                }
                if (from != null) from.delete();
                String s = said;
                main.post(() -> say(s));
            });
        }
    }

    /** Copies the chosen files into the app, because the right to read them ends with this screen. */
    private void take(List<Uri> chosen) {
        String trouble = "";
        long left = MOST;
        for (File f : attached) left -= f.length();
        for (Uri u : chosen) {
            String name = "file";
            try (Cursor c = getContentResolver().query(u, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (c != null && c.moveToFirst() && c.getString(0) != null) name = c.getString(0).replace('/', '_');
            }
            File dir = room(String.valueOf(System.nanoTime()));
            File to = new File(dir.getPath() + " " + name);
            try (InputStream in = getContentResolver().openInputStream(u); OutputStream out = new FileOutputStream(to)) {
                left -= copy(in, out, left);
                main.post(() -> { attached.add(to); listAttached.run(); });
            } catch (IOException | SecurityException e) {
                to.delete();
                trouble = name + " was not attached: " + e.getMessage();
            }
        }
        String s = trouble;
        main.post(() -> say(s));
    }

    private static long copy(InputStream in, OutputStream out, long most) throws IOException {
        if (in == null || out == null) throw new IOException("the file cannot be opened");
        byte[] part = new byte[1 << 16];
        long all = 0;
        for (int n; (n = in.read(part)) > 0; all += n) {
            if (all + n > most) throw new IOException("the files are too large together, at most 23 MB per message");
            out.write(part, 0, n);
        }
        return all;
    }

    @Override
    public void onBackPressed() {
        if (shown.equals("mail list")) home();
        else if (shown.startsWith("mail")) { clean(); showMail(box, null); }
        else super.onBackPressed();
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
