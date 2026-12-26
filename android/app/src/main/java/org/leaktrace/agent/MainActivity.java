package org.leaktrace.agent;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.BitmapFactory;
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
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.format.DateUtils;
import android.text.format.Formatter;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.webkit.MimeTypeMap;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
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
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Enrolment, the notice, what the app does and has recorded, documents and receipts, LeakTrace's own mail, and the way out. */
public class MainActivity extends Activity {
    static volatile boolean open;       // on the screen now: no update meanwhile

    private interface Then { void run(Object value) throws JSONException; }

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable tick = this::refresh;
    private Ui ui;
    private LinearLayout page;
    private ScrollView scroll;
    private int parts;              // views on this page so far: they come in one after the other
    private TextView message;
    private AlertDialog dialog;
    private String shown = "";
    private int visit;              // goes up with every page: an answer that comes late must not replace a newer one
    private boolean newCode;
    private List<Uri> given;        // shared from another app and not shown yet
    private String givenText = "";
    private String givenCode = "";  // from a leaktrace: link, such as the QR code in the console

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        ui = new Ui(this);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(ui.px(20), ui.px(4), ui.px(20), ui.px(28));
        scroll = new ScrollView(this);
        scroll.setClipToPadding(false);
        scroll.addView(page);
        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.addView(head());
        all.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(all);
        clean();
        if (saved == null) shared(getIntent());
    }

    /** What the person shared from another app, for example a chat. It is only shown; they hand it in with a button. */
    private void shared(Intent i) {
        String action = i == null ? null : i.getAction();
        if (Intent.ACTION_VIEW.equals(action) && i.getData() != null && "leaktrace".equals(i.getData().getScheme())) {
            givenCode = i.getData().toString();         // only filled in; the person reads the notice and answers as always
            if (shown.equals("code")) shown = "";
        }
        if (!Intent.ACTION_SEND.equals(action) && !Intent.ACTION_SEND_MULTIPLE.equals(action)) return;
        List<Uri> files = new ArrayList<>();
        if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            ArrayList<Uri> many = i.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
            if (many != null) files.addAll(many);
        } else if (i.getParcelableExtra(Intent.EXTRA_STREAM) != null) files.add(i.getParcelableExtra(Intent.EXTRA_STREAM));
        // another app must not make this one read its own files
        files.removeIf(u -> u == null || !"content".equals(u.getScheme()) || getPackageName().equals(u.getAuthority()));
        CharSequence text = i.getCharSequenceExtra(Intent.EXTRA_TEXT);
        given = files;
        givenText = text == null ? "" : text.toString();
        if (files.isEmpty() && givenText.isEmpty()) given = null;
        shown = "";
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        shared(i);
    }

    /** Dark is the normal look. A light one can be chosen, whatever the phone's own setting is. */
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        Configuration c = new Configuration();
        c.fontScale = 0;                    // not decided here: the person's own text size stays
        c.uiMode = light(base) ? Configuration.UI_MODE_NIGHT_NO : Configuration.UI_MODE_NIGHT_YES;
        applyOverrideConfiguration(c);
    }

    private static boolean light(Context c) {
        return c.getSharedPreferences("look", MODE_PRIVATE).getBoolean("light", false);
    }

    private View head() {
        LinearLayout h = new LinearLayout(this);
        h.setGravity(Gravity.CENTER_VERTICAL);
        h.setPadding(ui.px(20), ui.px(8), ui.px(8), ui.px(4));
        ImageView mark = new ImageView(this);
        mark.setImageResource(R.drawable.mark);
        mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        h.addView(mark);
        TextView name = ui.dress(new TextView(this), 15.5f, R.color.ink, 600);
        name.setText("LeakTrace");
        name.setPadding(ui.px(10), 0, 0, 0);
        h.addView(name, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        boolean light = light(this);
        ImageButton turn = new ImageButton(this, null, android.R.attr.borderlessButtonStyle);
        turn.setImageResource(light ? R.drawable.dark : R.drawable.light);
        turn.setContentDescription(light ? "Dark colours" : "Light colours");
        turn.setMinimumWidth(ui.px(48));
        turn.setMinimumHeight(ui.px(48));
        turn.setOnClickListener(v -> {
            if (writing()) { say("Go back to the first page before."); return; }      // a page made anew would lose what was written
            getSharedPreferences("look", MODE_PRIVATE).edit().putBoolean("light", !light).apply();
            recreate();
        });
        h.addView(turn);
        return h;
    }

    @Override
    protected void onResume() {
        super.onResume();
        open = true;
        refresh();
    }

    @Override
    protected void onPause() {
        super.onPause();
        open = false;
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
                    else failed(got);
                } catch (JSONException e) {
                    wrong(e.toString());
                }
            });
        });
    }

    /** For an answer that fills or opens a page: dropped when the person has gone on to another one meanwhile. */
    private void askHere(String what, String arg, Then then) {
        int here = visit;
        ask(what, arg, v -> { if (visit == here) then.run(v); });
    }

    private void failed(JSONObject got) {
        wrong(got.optString("error"));
        String key = got.optString("key");              // somebody's key is new: only the person can say whether it is right
        if (!key.isEmpty()) new AlertDialog.Builder(this).setTitle("A new key").setMessage(got.optString("error"))
                .setNegativeButton("Not now", null)
                .setPositiveButton("I asked, it is right", (d, w) -> ask("accept", key, v -> say("Accepted. Now try it again."))).show();
    }

    private void refresh() {
        main.removeCallbacks(tick);
        ask("state", "", v -> {
            JSONObject s = (JSONObject) v;
            if (writing() && s.getBoolean("agreed")) return;      // back from the file picker
            if (!s.getBoolean("enrolled") || newCode) showCode();
            else if (!s.getBoolean("agreed")) {
                showStopped();
                JSONObject now = s.optJSONObject("status");
                if (now != null && now.optString("state").equals("notice changed")) ask("notice", "", n -> showNotice((JSONObject) n));
            }
            else if (given != null) handIn();
            else if (!Core.mayReadFiles(this)) showPermission();
            else showStatus(s);
        });
    }

    private boolean writing() { return shown.startsWith("mail") || shown.equals("hand in"); }

    // --- pages; each is built once and stays until another one replaces it ---
    private boolean begin(String name, String title) {
        if (shown.equals(name)) return false;
        shown = name;
        visit++;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        page.removeAllViews();
        parts = 0;
        scroll.scrollTo(0, 0);
        TextView t = ui.dress(new TextView(this), 25, R.color.ink, 600);
        t.setText(title);
        Ui.heading(t);
        add(t, 10);
        return true;
    }

    private void add(View v, int above) {
        page.addView(v, ui.wide(above));
        ui.enter(v, parts++);
    }

    private TextView text(String s) {
        TextView t = ui.dress(new TextView(this), 15, R.color.soft, 400);
        t.setText(s);
        add(t, 8);
        return t;
    }

    private Button button(CharSequence label, Runnable onClick) { return button(label, false, onClick); }

    /** first: the one step a page is there for. */
    private Button button(CharSequence label, boolean first, Runnable onClick) {
        Button b = ui.button(label, first);
        b.setOnClickListener(v -> {
            // on a small screen the keyboard would cover the message that follows
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(v.getWindowToken(), 0);
            say("");
            onClick.run();
        });
        add(b, 8);
        return b;
    }

    /** The line that says what is going on, or what went wrong. */
    private TextView line() {
        TextView t = text("");
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        t.setCompoundDrawablePadding(ui.px(8));
        return t;
    }

    private void say(String s) { say(s, false); }

    private void wrong(String s) { say(s, true); }

    private void say(String s, boolean wrong) {
        if (message == null) return;
        message.setText(s);
        message.setTextColor(getColor(wrong ? R.color.bad : R.color.soft));
        message.setCompoundDrawablesRelativeWithIntrinsicBounds(wrong && !s.isEmpty() ? R.drawable.wrong : 0, 0, 0, 0);
        if (wrong) ui.shake(message);
        if (!s.isEmpty()) message.post(() -> message.requestRectangleOnScreen(new Rect(0, 0, message.getWidth(), message.getHeight())));
    }

    private void showCode() {
        if (!begin("code", "Connect this phone")) return;
        text("Paste the enrolment code your administrator gave you. You will read the terms and privacy notice next. "
                + "Nothing is checked or recorded before you agree to it.");
        EditText code = ui.field("Enrolment code");
        code.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        ui.data(code);                      // after the input type, which sets a typeface of its own
        code.setTextSize(13);
        code.setMaxLines(3);                // so that "Continue" stays above the keyboard of a small phone
        code.setText(givenCode);
        givenCode = "";
        add(code, 14);
        button("Continue", true, () -> {
            say("Connecting…");
            ask("enrol", code.getText().toString(), v -> { say(""); newCode = false; showNotice((JSONObject) v); });
        });
        message = line();
    }

    /** The pop-up: it stays until one of the two answers is pressed. */
    private void showNotice(JSONObject n) throws JSONException {
        if (dialog != null && dialog.isShowing()) return;
        String version = n.getString("version");
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(ui.px(20), ui.px(18), ui.px(20), ui.px(16));
        TextView title = ui.dress(new TextView(this), 20, R.color.ink, 600);
        title.setText(n.getString("title"));
        Ui.heading(title);
        box.addView(title);
        View far = new View(this);                      // how much of the notice has been read
        far.setBackgroundColor(getColor(R.color.accent));
        far.setPivotX(0);
        far.setScaleX(0);
        LinearLayout.LayoutParams thin = ui.wide(12);
        thin.height = ui.px(2);
        box.addView(far, thin);
        TextView body = ui.dress(new TextView(this), 15, R.color.soft, 400);
        body.setText(n.getString("text"));
        body.setPadding(0, ui.px(12), 0, ui.px(12));
        ScrollView words = new ScrollView(this);
        words.addView(body);
        words.setOnScrollChangeListener((v, x, y, ox, oy) -> far.setScaleX(Math.min(1, (float) y / Math.max(1, body.getHeight() - words.getHeight()))));
        box.addView(words, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        dialog = new AlertDialog.Builder(this).setView(box).setCancelable(false).create();
        answer(box, n.getString("decline"), () -> stop("declined"));
        answer(box, n.getString("agree"), () -> ask("agree", version, v -> {
            CheckJob.start(this);
            if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
            refresh();
        }));
        ui.enter(box, 0);
        dialog.show();
    }

    /** Both answers look the same and are always whole: a dialog's own buttons are cut off on a narrow screen. */
    private void answer(LinearLayout box, String label, Runnable then) {
        Button b = ui.button(label, false);
        b.setSingleLine(true);
        b.setOnClickListener(v -> { dialog.dismiss(); then.run(); });
        box.addView(b, ui.wide(8));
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
        seal(false);
        text("Nothing on this phone is checked or recorded. You can uninstall the app now.");
        text("What was recorded before is kept for the time in the notice, unless you ask for it to be erased.");
        button("Read the notice again", () -> ask("notice", "", v -> showNotice((JSONObject) v)));
        mine();
        button("Use another code", () -> { newCode = true; refresh(); });
        message = line();
    }

    private void showPermission() {
        if (!begin("permission", "One more step")) return;
        text("Android asks separately before an app may read files in Download and Documents. The permission is called "
                + "\"All files access\". LeakTrace opens only those two folders.");
        button("Allow access to files", true, () -> {
            if (Build.VERSION.SDK_INT >= 30) {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName())));
            } else {
                requestPermissions(new String[] {Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
            }
        });
        button("Stop and withdraw", () -> stop("withdrawn"));
        message = line();
    }

    private final Map<String, TextView> facts = new HashMap<>();

    private void seal(boolean on) {
        LinearLayout.LayoutParams p = ui.wide(12);
        p.width = p.height = ui.px(60);
        page.addView(new Ui.Seal(this, on), p);
    }

    private void showStatus(JSONObject s) {
        if (begin("status", "LeakTrace is active")) {
            seal(true);
            LinearLayout card = ui.card();
            facts.clear();
            for (String f : new String[] {"For", "Folders", "State", "Last check", "Files read last time", "Matching files reported", "Server's log", "Version"}) facts.put(f, ui.fact(card, f));
            for (String f : new String[] {"Last check", "Files read last time", "Matching files reported", "Server's log", "Version"}) ui.data(facts.get(f));
            facts.get("For").setText(s.optString("for"));
            facts.get("Folders").setText("Download, Documents");
            add(card, 16);
            String notice = s.optString("notice");
            mail = button("Mail", true, () -> showMail("inbox", null));
            trouble = button("What is wrong with the server", () -> showTrouble(""));
            button("Documents", this::documents);
            button("Hand in a copy", this::handIn);
            updates = button("Allow automatic updates", () -> startActivity(
                    new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName()))));
            button("Check now", () -> { CheckJob.now(this); say("A check was asked for. The state above changes when it ends."); });
            button("Read the notice", () -> read("Terms and privacy notice", notice));
            mine();
            button("Stop and withdraw", () -> stop("withdrawn"));
            message = line();
            CheckJob.start(this);
        }
        JSONObject now = s.optJSONObject("status"), last = now == null ? null : now.optJSONObject("last");
        long at = now == null ? 0 : now.optLong("at");
        String state = now == null ? "" : now.optString("state", "waiting for the first check"), why = now == null ? "" : now.optString("why");
        ui.change(facts.get("State"), (state.isEmpty() ? "" : Character.toUpperCase(state.charAt(0)) + state.substring(1)) + (why.isEmpty() ? "" : ". " + why));
        ui.change(facts.get("Last check"), at == 0 ? "not yet" : DateUtils.formatDateTime(this, at * 1000, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME));
        ui.change(facts.get("Files read last time"), String.valueOf(last == null ? 0 : last.optInt("read")));
        boolean may = Update.allowed(this);
        updates.setVisibility(may ? View.GONE : View.VISIBLE);
        ui.change(facts.get("Version"), Update.version(this) + (may ? "" : ". Android asks you before each update."));
        boolean bad = now != null && !now.optString("log").isEmpty();
        ui.change(facts.get("Server's log"), s.optString("log"));
        trouble.setVisibility(bad ? View.VISIBLE : View.GONE);
        ui.change(facts.get("Matching files reported"), String.valueOf(now == null ? 0 : now.optInt("found")));
        int unread = now == null ? 0 : now.optInt("unread");
        String label = unread == 0 ? "Mail" : "Mail (" + unread + " new)";
        if (!label.contentEquals(mail.getText())) mail.setText(label);
        main.postDelayed(tick, 2000);
    }

    // --- LeakTrace's own mail ---
    private static final int ATTACH = 2, SAVE = 3, BRING = 4;
    private static final long MOST = 23L << 20;         // as in device.py
    private final List<File> attached = new ArrayList<>();
    private Button mail, updates, trouble;
    private String box = "inbox";
    private Long older;             // the list goes on after this message; null: from the newest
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
        older = before;
        boolean inbox = which.equals("inbox");
        mailPage("list", inbox ? "Inbox" : "Sent");
        button("Write a message", true, () -> write("", ""));
        button(inbox ? "Show sent messages" : "Show inbox", () -> showMail(inbox ? "sent" : "inbox", null));
        message = line();
        say("Fetching…");
        CheckJob.mailSeen(this);
        askHere("mail", which + (before == null ? "" : "&before=" + before), v -> {
            JSONObject got = (JSONObject) v;
            JSONArray all = got.getJSONArray("messages");
            message.setText("Your address: " + got.getString("address") + ". It works only inside LeakTrace." + (all.length() == 0 ? "\nNo messages." : ""));
            for (int i = 0; i < all.length(); i++) {
                JSONObject m = all.getJSONObject(i);
                String who = inbox ? m.getJSONObject("from").getString("name") : people(m.getJSONArray("to"), false);
                int files = m.getJSONArray("files").length();
                SpannableStringBuilder row = new SpannableStringBuilder(m.getBoolean("unread") ? "New: " : "");
                row.setSpan(new ForegroundColorSpan(getColor(R.color.glow)), 0, row.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                int second = row.append(subject(m)).append("\n").length();
                row.append(who).append(", ").append(when(this, m)).append(files == 0 ? "" : ", " + files + (files == 1 ? " file" : " files"));
                row.setSpan(new ForegroundColorSpan(getColor(R.color.soft)), second, row.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                row.setSpan(new RelativeSizeSpan(.88f), second, row.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                button(row, () -> open(m.optInt("id"))).setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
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
        askHere("mail_read", String.valueOf(id), v -> {
            JSONObject m = (JSONObject) v, from = m.getJSONObject("from");
            mailPage("message", subject(m));
            text("From: " + people(new JSONArray().put(from), true) + "\nTo: " + people(m.getJSONArray("to"), true) + "\nSent: " + when(this, m));
            TextView words = text(m.getString("text"));
            words.setTextColor(getColor(R.color.ink));
            words.setTextIsSelectable(true);
            JSONArray files = m.getJSONArray("files");
            for (int i = 0; i < files.length(); i++) {
                JSONObject f = files.getJSONObject(i);
                button("Save " + f.getString("name") + " (" + Formatter.formatShortFileSize(this, f.getLong("size")) + ")", () -> fetch(id, f.optInt("n"), !m.isNull("sealed")));
                if (f.getBoolean("protected")) text("Holds a protected document. Saving it is recorded like opening the document.");
                if (!f.getString("note").isEmpty()) text("Not checked for protected documents: " + f.getString("note") + ".");
            }
            message = line();
            String re = m.getString("subject");
            button("Reply", true, () -> write(from.optString("address"), re.toLowerCase().startsWith("re:") ? re : "Re: " + re));
            button("Delete", () -> new AlertDialog.Builder(this).setMessage("Delete this message from your mail?").setNegativeButton("Keep", null)
                    .setPositiveButton("Delete", (d, w) -> askHere("mail_delete", String.valueOf(id), x -> showMail(box, older))).show());
            button("Back", () -> showMail(box, older));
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
        listAttached = () -> files.setText(names("No files attached", "Attached:"));
        button("Remove the files", () -> { clean(); listAttached.run(); });
        boolean[] shut = {false};           // sealed: only the people addressed can read it
        Button seal = button("Seal it", () -> { });
        TextView sealing = text("");
        java.util.function.Consumer<Boolean> turn = on -> {
            shut[0] = on;
            seal.setText(on ? "Do not seal it" : "Seal it");
            sealing.setText(on ? "Sealed: only the people addressed can read it. The server sees who writes to whom, but not what." : "");
        };
        seal.setOnClickListener(v -> turn.accept(!shut[0]));
        seal.setVisibility(View.GONE);
        ask("mail_forms", "", v -> {
            JSONArray may = (JSONArray) v;
            if (may.getBoolean(1)) turn.accept(true);
            else if (may.getBoolean(0)) seal.setVisibility(View.VISIBLE);
        });
        message = line();
        Button[] send = new Button[1];
        send[0] = button("Send", true, () -> {
            try {
                JSONArray paths = new JSONArray();
                for (File f : attached) paths.put(f.getPath());
                JSONObject arg = new JSONObject().put("to", names.getText().toString()).put("subject", about.getText().toString())
                        .put("text", body.getText().toString().trim()).put("files", paths).put("seal", shut[0]);
                say("Checking and sending…");
                send[0].setEnabled(false);
                int here = visit;
                worker.execute(() -> {
                    JSONObject got = Core.call(this, "mail_send", arg.toString());
                    main.post(() -> {
                        if (isDestroyed()) return;
                        send[0].setEnabled(true);
                        if (!got.optBoolean("ok")) { failed(got); return; }     // what was written stays
                        if (visit != here) { say("Your message was sent."); return; }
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

    /** LeakTrace never looks into chats or mail apps; what a person saw there they can hand in themselves. */
    private void handIn() {
        List<Uri> files = given == null ? new ArrayList<>() : given;
        String words = givenText;
        given = null;
        givenText = "";
        main.removeCallbacks(tick);
        shown = "";
        begin("hand in", "Hand in a copy");
        clean();
        text("The server compares it with the protected documents and does not keep it. That you handed it in, a hash and what you write about where you saw it are recorded.");
        EditText where = field("Where did you see it?", "", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        EditText body = field("Text, if it is not a file", words, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        body.setMinLines(3);
        body.setMaxLines(8);
        body.setGravity(Gravity.TOP);
        button("Choose files", () -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true), ATTACH));
        TextView list = text("No files chosen");
        listAttached = () -> list.setText(names("No files chosen", "Files:"));
        message = line();
        Button[] send = new Button[1];
        send[0] = button("Hand in", true, () -> {
            try {
                JSONArray paths = new JSONArray();
                for (File f : attached) paths.put(f.getPath());
                String arg = new JSONObject().put("text", body.getText().toString()).put("source", where.getText().toString()).put("files", paths).toString();
                say("Comparing…");
                send[0].setEnabled(false);
                int here = visit;
                worker.execute(() -> {
                    JSONObject got = Core.call(this, "hand_in", arg);
                    main.post(() -> {
                        if (isDestroyed()) return;
                        send[0].setEnabled(true);
                        if (!got.optBoolean("ok")) { wrong(got.optString("error")); return; }     // what was chosen stays
                        if (visit != here) { say(got.optString("value")); return; }
                        clean();
                        body.setText("");
                        listAttached.run();
                        say(got.optString("value"));
                    });
                });
            } catch (JSONException e) {
                say(e.toString());
            }
        });
        button("Back", this::home);
        int here = visit;
        if (!files.isEmpty()) worker.execute(() -> take(files, here));
    }

    private String names(String none, String some) {
        StringBuilder s = new StringBuilder(attached.isEmpty() ? none : some);
        for (File f : attached) s.append("\n").append(f.getName().substring(f.getName().indexOf(' ') + 1));
        return s.toString();
    }

    private EditText field(String hint, String value, int type) {
        EditText e = ui.field(hint);
        e.setInputType(type);
        e.setText(value);
        add(e, 8);
        return e;
    }

    // --- documents: signed for and opened on the phone, or only looked at ---
    private void documents() {
        mailPage("documents", "Documents");
        message = line();
        say("Fetching…");
        askHere("documents", "", v -> {
            JSONArray all = (JSONArray) v;
            say(all.length() == 0 ? "Nobody has shared a document with you." : "The phone opens documents itself, with keys that stay on it. Every opening leaves a receipt.");
            for (int i = 0; i < all.length(); i++) {
                JSONObject f = all.getJSONObject(i);
                String title = f.getString("title"), doc = f.getString("doc_id");
                String until = f.isNull("ends") ? "" : ", until " + DateUtils.formatDateTime(this, f.getLong("ends") * 1000, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME);
                if (f.getBoolean("ended")) text(title + ": your time for it is over");
                else if (f.getBoolean("look_only")) button("Look at " + title + until, () -> look(title, doc, UUID.randomUUID().toString().replace("-", ""), 1, false));
                else {
                    String name = f.getString("filename");
                    button("Open " + title + until, () -> {
                        say(f.optBoolean("sealed") ? "Signing for it. It is sealed, so a witness has to help; this can take a minute…" : "Signing for it and fetching it…");
                        keep("open", args("doc", doc), name, "Your receipt is log entry ");
                    });
                    if (f.optBoolean("personal")) text("Your copy of it is worded for you.");
                }
            }
            button("Receipts", this::receipts);
            button("My keys", this::showKeys);
            button("Back", this::home);
        });
    }

    /** What this person signed for, and whether the server's log really holds it. */
    private void receipts() {
        mailPage("receipts", "Receipts");
        message = line();
        say("Checking the server's log…");
        askHere("receipts", "", v -> {
            JSONObject s = (JSONObject) v;
            if (!s.getString("trouble").isEmpty()) { showTrouble(s.getString("trouble")); return; }
            JSONArray all = s.getJSONArray("receipts");
            say(s.getString("says") + (all.length() == 0 ? "\nYou have not opened a document on this phone yet." : "\nTap a receipt to save it."));
            for (int i = 0; i < all.length(); i++) {
                JSONObject r = all.getJSONObject(i);
                SpannableStringBuilder row = new SpannableStringBuilder(r.getString("title")).append("\n");
                int second = row.length();
                row.append(when(this, r)).append(", entry ").append(String.valueOf(r.getLong("number"))).append("\n").append(r.getString("state"));
                row.setSpan(new ForegroundColorSpan(getColor(R.color.soft)), second, row.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                row.setSpan(new RelativeSizeSpan(.88f), second, row.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                long n = r.getLong("number");
                button(row, () -> keep("copy", args("from", String.valueOf(n)), "receipt-" + n + ".json", "")).setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            }
            button("Back", this::documents);
        });
    }

    /** The server's keys or its log are not what this phone noted. Nothing is opened until the person settles it. */
    private void showTrouble(String why) {
        if (why.isEmpty()) { receipts(); return; }        // asks the server again and comes back here with the reason
        mailPage("trouble", "The server does not fit");
        seal(false);
        text(why).setTextColor(getColor(R.color.bad));
        text("This can be an attack, a mistake, or an old backup that was put back. LeakTrace opens no document until this is settled. Save the evidence, and ask your "
                + "administrator in another way than through LeakTrace.");
        button("Save the evidence", true, () -> keep("copy", args("from", "server"), "leaktrace-server-evidence.json", ""));
        button("My administrator has explained it", () -> new AlertDialog.Builder(this).setTitle("Trust the server again?")
                .setMessage("The phone then notes the server's keys and its log anew. Go on only if your administrator told you why they changed, for example face to face or by phone. "
                        + "What was noted before and the evidence stay on this phone.")
                .setNegativeButton("Not now", null).setPositiveButton("Trust it again", (d, w) -> ask("settle", "", v -> receipts())).show());
        message = line();
        button("Back", this::home);
    }

    // --- the person's own keys ---
    private String phrase = "";     // typed on the keys page, while the person chooses the file

    private void showKeys() {
        mailPage("keys", "My keys");
        text("Your keys sign for documents and open what was sealed for you. They were made on this phone and stay on it. To use the same ones on another device or in the browser, "
                + "save a backup and bring it there. Without a backup, sealed mail is lost when this phone is.");
        TextView id = ui.data(text(""));
        id.setTextIsSelectable(true);
        ask("keys", "", v -> id.setText(String.valueOf(v).isEmpty() ? "The phone makes them when you first open a document or save a backup." : "Your key ID:\n" + v));
        int secret = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
        EditText first = field("Passphrase, 12 characters or more", "", secret), again = field("The same once more, for a new backup", "", secret);
        message = line();
        button("Save a backup", true, () -> {
            if (!first.getText().toString().equals(again.getText().toString())) { wrong("The two passphrases differ."); return; }
            say("Locking your keys…");
            keep("back_up", args("phrase", first.getText().toString()), null, "Whoever has the file and the passphrase can sign as you. Without the passphrase nobody can open it, you neither.");
        });
        button("Bring keys from a backup", () -> {
            phrase = first.getText().toString();
            if (phrase.isEmpty()) { wrong("First type the passphrase of the backup."); return; }
            startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), BRING);
        });
        button("Back", this::documents);
    }

    /** One page. Android leaves it out of screenshots, recordings and the list of recent apps. */
    private void look(String title, String doc, String session, int number, boolean large) {
        say("Fetching the page…");
        File picture = room("page.png");
        int wide = getResources().getDisplayMetrics().widthPixels * (large ? 2 : 1);
        try {
            askHere("look", new JSONObject().put("doc", doc).put("session", session).put("page", number).put("width", Math.min(1240, wide)).put("path", picture.getPath()).toString(), v -> {
                JSONObject p = (JSONObject) v;
                shown = "";
                mailPage("look", title);
                getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                ImageView sheet = new ImageView(this);
                sheet.setImageBitmap(BitmapFactory.decodeFile(picture.getPath()));
                picture.delete();
                sheet.setAdjustViewBounds(true);
                int at = p.getInt("page"), all = p.getInt("pages");
                sheet.setContentDescription("Page " + at + " of " + all + " of " + title);
                HorizontalScrollView side = new HorizontalScrollView(this);
                side.addView(sheet, new ViewGroup.LayoutParams(wide - ui.px(large ? 0 : 48), ViewGroup.LayoutParams.WRAP_CONTENT));
                add(side, 8);
                text("Page " + at + " of " + all + ". " + (p.getString("note").isEmpty() ? "" : p.getString("note") + " ") + "Your name and a code are on it. That you looked is log entry " + p.getLong("log_index") + ".");
                message = line();
                if (at < all) button("Next page", true, () -> look(title, doc, session, at + 1, large));
                if (at > 1) button("Previous page", () -> look(title, doc, session, at - 1, large));
                button(large ? "Smaller" : "Larger", () -> look(title, doc, session, at, !large));
                button("Close", () -> { clean(); documents(); });
                if (!p.isNull("ends")) {
                    String here = session;
                    looking = here;
                    main.postDelayed(() -> { if (shown.equals("mail look") && looking.equals(here)) { clean(); documents(); } },
                            Math.max(0, p.getLong("ends") * 1000 - System.currentTimeMillis()));
                }
            });
        } catch (JSONException e) {
            say(e.toString());
        }
    }

    private String looking = "";

    private void fetch(int id, int n, boolean sealed) {
        say("Fetching…");
        keep("mail_file", args("id", id, "n", n, "sealed", sealed), null, "");
    }

    private static JSONObject args(Object... pairs) {
        try {
            JSONObject o = new JSONObject();
            for (int i = 0; i < pairs.length; i += 2) o.put((String) pairs[i], pairs[i + 1]);
            return o;
        } catch (JSONException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /** Lets a bridge.py action write a file into the app and asks the person where it goes. name: null when the action gives it. */
    private void keep(String what, JSONObject arg, String name, String said) {
        if (keeping) { wrong("One file is still on its way. Save that one first."); return; }
        if (worker.isShutdown()) return;
        keeping = true;
        fetched = room("fetched");
        try {
            arg.put("path", fetched.getPath());
        } catch (JSONException e) {
            throw new IllegalArgumentException(e);
        }
        worker.execute(() -> {
            JSONObject got = Core.call(this, what, arg.toString());
            main.post(() -> {
                if (isDestroyed()) return;
                if (!got.optBoolean("ok")) { keeping = false; failed(got); return; }
                Object v = got.opt("value");
                say("");
                where(name == null ? String.valueOf(v) : name, name == null ? said : said + (v instanceof Number ? v + "." : ""));
            });
        });
    }

    private String afterSaving = "";
    private boolean keeping;        // one at a time: a second file would take the place of the first before it is saved

    private void where(String name, String said) {
        afterSaving = said;
        String type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substring(name.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT));
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(type == null ? "application/octet-stream" : type).putExtra(Intent.EXTRA_TITLE, name)
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload")), SAVE);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == ATTACH && result == RESULT_OK && data != null) {
            List<Uri> chosen = new ArrayList<>();
            if (data.getClipData() != null) for (int i = 0; i < data.getClipData().getItemCount(); i++) chosen.add(data.getClipData().getItemAt(i).getUri());
            else if (data.getData() != null) chosen.add(data.getData());
            int here = visit;
            worker.execute(() -> take(chosen, here));
        } else if (request == BRING && result == RESULT_OK && data != null && data.getData() != null) {
            Uri from = data.getData();
            File to = room("backup");
            worker.execute(() -> {
                String wrong = "";
                try (InputStream in = getContentResolver().openInputStream(from); OutputStream out = new FileOutputStream(to)) {
                    copy(in, out, 1 << 20);
                } catch (IOException | RuntimeException e) {
                    wrong = "The file could not be read: " + e.getMessage();
                }
                String w = wrong;
                main.post(() -> {
                    if (!w.isEmpty()) { to.delete(); wrong(w); return; }
                    ask("bring", args("path", to.getPath(), "phrase", phrase).toString(), v -> { if (shown.equals("mail keys")) showKeys(); say(String.valueOf(v)); });
                    phrase = "";
                });
            });
        } else if (request == SAVE) {
            keeping = false;
            File from = fetched;
            String more = afterSaving;
            Uri to = result == RESULT_OK && data != null ? data.getData() : null;
            worker.execute(() -> {
                String said = "The file was not saved." + (more.startsWith("Your receipt") ? " " + more : "");      // the opening is on record all the same
                if (to != null && from != null && from.exists()) {
                    try (InputStream in = new FileInputStream(from); OutputStream out = getContentResolver().openOutputStream(to, "wt")) {
                        copy(in, out, Long.MAX_VALUE);
                        said = ("Saved. " + more).trim();
                    } catch (IOException | RuntimeException e) {
                        said = "The file could not be saved: " + e.getMessage();
                    }
                }
                if (from != null) from.delete();
                String s = said;
                boolean saved = s.startsWith("Saved.");
                main.post(() -> {
                    say(s);
                    if (saved && shown.equals("mail documents")) new AlertDialog.Builder(this).setMessage(s).setNegativeButton("Close", null)
                            .setPositiveButton("Open it in another app", (d, w) -> show(to)).show();
                });
            });
        }
    }

    private void show(Uri file) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(file, getContentResolver().getType(file)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
        } catch (ActivityNotFoundException e) {
            wrong("No app on this phone opens this kind of file.");
        }
    }

    /** Copies the chosen files into the app, because the right to read them ends with this screen. */
    private void take(List<Uri> chosen, int here) {
        String trouble = "";
        long left = MOST;
        for (File f : attached) left -= f.length();
        for (Uri u : chosen) {
            String name = "file";
            try (Cursor c = getContentResolver().query(u, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (c != null && c.moveToFirst() && c.getString(0) != null) name = c.getString(0).replace('/', '_');
            } catch (RuntimeException e) {      // the other app has taken the right to read it back, or does not answer: opening it says so
                name = "file";
            }
            File dir = room(String.valueOf(System.nanoTime()));
            File to = new File(dir.getPath() + " " + name);
            try (InputStream in = getContentResolver().openInputStream(u); OutputStream out = new FileOutputStream(to)) {
                left -= copy(in, out, left);
                main.post(() -> {
                    if (visit != here) { to.delete(); return; }        // chosen for a message that is not being written any more
                    attached.add(to);
                    listAttached.run();
                });
            } catch (IOException | RuntimeException e) {
                to.delete();
                trouble = name + " was not attached: " + e.getMessage();
            }
        }
        String s = trouble;
        main.post(() -> { if (visit == here) say(s); });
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
        if (shown.equals("mail list") || shown.equals("hand in") || shown.equals("mail documents")) home();
        else if (shown.equals("mail trouble") || shown.equals("mail ask")) home();
        else if (shown.equals("mail look") || shown.equals("mail receipts") || shown.equals("mail keys")) { clean(); documents(); }
        else if (shown.startsWith("mail")) { clean(); showMail(box, older); }
        else super.onBackPressed();
    }

    private void mine() {
        button("See my data", () -> ask("data", "", v -> read("What is recorded about you", String.valueOf(v),
                "Save everything", () -> keep("data_file", args(), "my-leaktrace-data.json", ""))));
        button("Ask the organisation", this::askThem);
    }

    /** The rights in the notice, each as a request the organisation has to answer. */
    private void askThem() {
        mailPage("ask", "Ask the organisation");
        text("Write what they should know, if you want to, and tap what you ask for. You get an answer within the time in the notice; it appears under \"See my data\".");
        EditText words = field("What they should know", "", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        words.setMinLines(2);
        words.setGravity(Gravity.TOP);
        message = line();
        askHere("kinds", "", v -> {
            JSONArray all = (JSONArray) v;
            for (int i = 0; i < all.length(); i++) {
                String kind = all.getJSONArray(i).getString(0), label = all.getJSONArray(i).getString(1);
                button(label, () -> ask("ask", kind + " " + words.getText().toString().trim(), x -> { words.setText(""); say("Sent: " + label + "."); }));
            }
            button("Back", this::home);
        });
    }

    private void read(String title, String body) {
        read(title, body, "Share a copy", () -> startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, body), title)));
    }

    private void read(String title, String body, String more, Runnable then) {
        TextView words = ui.dress(new TextView(this), 14.5f, R.color.soft, 400);
        words.setText(body);
        words.setTextIsSelectable(true);
        words.setPadding(ui.px(24), ui.px(12), ui.px(24), ui.px(12));
        ScrollView long_ = new ScrollView(this);
        long_.addView(words);
        new AlertDialog.Builder(this).setTitle(title).setView(long_).setPositiveButton("Close", null)
                .setNeutralButton(more, (d, w) -> then.run()).show();
    }
}
