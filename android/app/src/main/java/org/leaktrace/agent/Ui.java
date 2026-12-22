package org.leaktrace.agent;

import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PathMeasure;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.DecelerateInterpolator;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.dynamicanimation.animation.DynamicAnimation;
import androidx.dynamicanimation.animation.FloatPropertyCompat;
import androidx.dynamicanimation.animation.SpringAnimation;
import androidx.dynamicanimation.animation.SpringForce;

/**
 * Obsidian Evidence on the phone: colours (res/values), type, buttons, cards, the drawn seal, and motion with springs.
 * Teal means active or checked, copper an attribution, red a failure, and each also says so in words. When the person has
 * removed animations in Android's settings, everything stands in its final place at once.
 */
final class Ui {
    private final Activity a;
    private final float dp;
    private final Typeface geist, mono;

    Ui(Activity a) {
        this.a = a;
        dp = a.getResources().getDisplayMetrics().density;
        geist = a.getResources().getFont(R.font.geist);
        mono = a.getResources().getFont(R.font.mono);
    }

    int px(float n) { return Math.round(n * dp); }

    static boolean calm() { return !ValueAnimator.areAnimatorsEnabled(); }

    // --- type ---
    <T extends TextView> T dress(T t, float size, int colour, int weight) {
        t.setTypeface(geist);
        t.setFontVariationSettings("'wght' " + weight);
        t.setTextSize(size);
        t.setTextColor(a.getColor(colour));
        t.setLineSpacing(0, 1.2f);
        return t;
    }

    static void heading(TextView t) {
        if (Build.VERSION.SDK_INT >= 28) t.setAccessibilityHeading(true);
    }

    /** Numbers, times and identifiers. */
    TextView data(TextView t) {
        t.setTypeface(mono);
        t.setFontVariationSettings("'wght' 400");
        return t;
    }

    // --- surfaces ---
    GradientDrawable shape(int fill, int edge) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(a.getColor(fill));
        d.setCornerRadius(px(edge == R.color.line ? 8 : 6));
        if (edge != 0) d.setStroke(Math.max(1, px(1)), a.getColor(edge));
        return d;
    }

    LinearLayout card() {
        LinearLayout c = new LinearLayout(a);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(shape(R.color.card, R.color.line));
        c.setPadding(px(16), px(10), px(16), px(10));
        return c;
    }

    /** A name and its value in a card; the value is returned. */
    TextView fact(LinearLayout card, String name) {
        LinearLayout row = new LinearLayout(a);
        row.setPadding(0, px(7), 0, px(7));
        TextView n = dress(new TextView(a), 14, R.color.mute, 400), v = dress(new TextView(a), 14.5f, R.color.ink, 500);
        n.setText(name);
        row.addView(n, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 5));
        row.addView(v, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 6));
        card.addView(row);
        return v;
    }

    Button button(CharSequence label, boolean first) {
        Button b = dress(new Button(a, null, 0), 15, first ? R.color.on : R.color.ink, 550);
        b.setText(label);
        b.setFocusable(true);
        b.setGravity(Gravity.CENTER);
        b.setMinHeight(px(48));
        b.setPadding(px(16), px(11), px(16), px(11));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(a.getColor(first ? R.color.press : R.color.ripple)),
                first ? shape(R.color.fill, 0) : shape(R.color.lift, R.color.press), null));
        SpringAnimation s = new SpringAnimation(b, SIZE, 1);
        s.getSpring().setStiffness(SpringForce.STIFFNESS_MEDIUM).setDampingRatio(.6f);
        s.setMinimumVisibleChange(DynamicAnimation.MIN_VISIBLE_CHANGE_SCALE);       // otherwise a change below 1 counts as none
        b.setOnTouchListener((v, e) -> {
            int what = e.getActionMasked();
            if (!calm() && what == MotionEvent.ACTION_DOWN) s.animateToFinalPosition(.97f);
            if (what == MotionEvent.ACTION_UP || what == MotionEvent.ACTION_CANCEL) {
                if (calm()) SIZE.setValue(v, 1); else s.animateToFinalPosition(1);
            }
            return false;       // the press itself is Android's
        });
        return b;
    }

    EditText field(String hint) {
        EditText e = dress(new EditText(a), 15.5f, R.color.ink, 400);
        e.setHint(hint);
        e.setHintTextColor(a.getColor(R.color.mute));
        StateListDrawable d = new StateListDrawable();
        GradientDrawable on = shape(R.color.card, R.color.edge);
        on.setStroke(px(2), a.getColor(R.color.accent));
        d.addState(new int[] {android.R.attr.state_focused}, on);
        d.addState(new int[0], shape(R.color.card, R.color.edge));
        e.setBackground(d);
        e.setPadding(px(13), px(12), px(13), px(12));
        return e;
    }

    LinearLayout.LayoutParams wide(int above) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = px(above);
        return p;
    }

    // --- motion ---
    private static final FloatPropertyCompat<View> SIZE = new FloatPropertyCompat<View>("size") {
        @Override public float getValue(View v) { return v.getScaleX(); }
        @Override public void setValue(View v, float to) { v.setScaleX(to); v.setScaleY(to); }
    };

    /** A view comes up into its place. The later ones on a page wait a moment, so the eye goes from top to bottom. */
    void enter(View v, int turn) {
        if (calm()) return;
        v.setAlpha(0);
        v.setTranslationY(px(16));
        v.postDelayed(() -> {
            v.animate().alpha(1).setDuration(160).start();
            SpringAnimation s = new SpringAnimation(v, DynamicAnimation.TRANSLATION_Y, 0);
            s.getSpring().setStiffness(SpringForce.STIFFNESS_LOW * 2).setDampingRatio(.85f);
            s.start();
        }, Math.min(turn, 10) * 26L);
    }

    /** A short no. */
    void shake(View v) {
        if (calm()) return;
        SpringAnimation s = new SpringAnimation(v, DynamicAnimation.TRANSLATION_X, 0);
        s.getSpring().setStiffness(SpringForce.STIFFNESS_HIGH).setDampingRatio(.18f);
        s.setStartVelocity(px(520)).start();
    }

    /** A new value: a number runs to it, and it lights up once so that the change is seen. */
    void change(TextView v, String to) {
        String was = v.getText().toString();
        if (was.equals(to)) return;
        v.setText(to);
        if (was.isEmpty() || calm()) return;
        if (was.matches("\\d{1,9}") && to.matches("\\d{1,9}")) {
            ValueAnimator n = ValueAnimator.ofInt(Integer.parseInt(was), Integer.parseInt(to)).setDuration(500);
            n.addUpdateListener(x -> v.setText(String.valueOf(x.getAnimatedValue())));
            n.start();
        }
        ValueAnimator c = ValueAnimator.ofObject(new ArgbEvaluator(), a.getColor(R.color.glow), a.getColor(R.color.ink)).setDuration(1100);
        c.addUpdateListener(x -> v.setTextColor((int) x.getAnimatedValue()));
        c.start();
    }

    /** The seal: a ring that closes and then takes its sign, a tick while LeakTrace runs and a bar when it does not. */
    static final class Seal extends View {
        private final Paint pen = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path sign = new Path(), part = new Path();
        private final boolean on;
        private float done = 1;

        Seal(Context c, boolean on) {
            super(c);
            this.on = on;
            pen.setStyle(Paint.Style.STROKE);
            pen.setStrokeCap(Paint.Cap.ROUND);
            pen.setStrokeJoin(Paint.Join.ROUND);
            pen.setColor(c.getColor(on ? R.color.accent : R.color.edge));
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);      // the heading says the same
            if (calm()) return;
            done = 0;
            ValueAnimator v = ValueAnimator.ofFloat(0, 1).setDuration(760);
            v.setInterpolator(new DecelerateInterpolator(1.4f));
            v.addUpdateListener(x -> { done = (float) x.getAnimatedValue(); invalidate(); });
            v.start();
        }

        @Override
        protected void onDraw(Canvas c) {
            float n = Math.min(getWidth(), getHeight()), w = n * .075f, r = n / 2 - w;
            pen.setStrokeWidth(w);
            c.drawArc(n / 2 - r, n / 2 - r, n / 2 + r, n / 2 + r, -90, 360 * Math.min(1, done * 1.6f), false, pen);
            if (done <= .55f) return;
            sign.reset();
            part.reset();
            sign.moveTo(n * (on ? .31f : .35f), n * (on ? .52f : .5f));
            if (on) sign.lineTo(n * .45f, n * .66f);
            sign.lineTo(n * (on ? .70f : .65f), n * (on ? .37f : .5f));
            PathMeasure m = new PathMeasure(sign, false);
            m.getSegment(0, m.getLength() * (done - .55f) / .45f, part, true);
            c.drawPath(part, pen);
        }
    }
}
