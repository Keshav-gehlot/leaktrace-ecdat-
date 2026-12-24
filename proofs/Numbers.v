(* Personal copies: the general theorems of PersonalCopies.v with the numbers the program uses (Limits.v).
   For every document of 32 to 2,000 places and at most 100 copies given out:
     wrong_report    however many files are compared, in at most 1 of 1,000 documents is ever anybody reported, alone or in a group,
                     whose copy was not used
   and with the rule for the first 10 files:
     two_named       from 160 places on, one of two people who mix their copies is named in at least 995 of 1,000 cases
     pair_reported   from  83 places on, the two of them are reported together in at least 995 of 1,000 cases
     three_reported  from 204 places on, three of them are reported together in at least 995 of 1,000 cases
   "whatever they do" is the function (mix, strat) that these statements quantify over. *)
From Coq Require Import ZArith List Lia Bool.
Import ListNotations.
Require Import PersonalCopies Limits.
Open Scope Z_scope.

(* --- the sums are computed row by row, as in Pascal's triangle --- *)
Fixpoint add2 (a b : list Z) : list Z := match a, b with x :: a, y :: b => (x + y) :: add2 a b | _, _ => [] end.

Lemma add2_nth : forall a b i u, nth_error (add2 a b) i = Some u -> exists x y, nth_error a i = Some x /\ nth_error b i = Some y /\ u = x + y.
Proof.
  induction a as [|x a IH]; intros b i u H; [destruct i; discriminate|]. destruct b as [|y b]; [destruct i; discriminate|].
  destruct i; simpl in *; [inversion H; eauto|apply IH; exact H].
Qed.

Definition is_row (f : Z -> Z) (l : list Z) : Prop := forall i u, nth_error l i = Some u -> u = f (Z.of_nat i).

Lemma ones_row f m : (forall i, 0 <= i -> f i = 1) -> is_row f (repeat 1 m).
Proof.
  intros H i u E. rewrite H by lia. apply nth_error_In, repeat_spec in E. exact E.
Qed.

Definition next (w : Z) (l : list Z) : list Z := add2 (map (Z.mul w) l) (0 :: map (Z.mul (if w =? 1 then 1 else 2)) l).

Lemma next_row w f h l : f (-1) = 0 -> (forall a, h a = (if w =? 1 then 1 else 2) * f (a - 1) + w * f a) -> is_row f l -> is_row h (next w l).
Proof.
  intros N H R i u E. apply add2_nth in E as (x & y & Ex & Ey & ->).
  rewrite nth_error_map in Ex. destruct (nth_error l i) as [u|] eqn:Eu; [|discriminate]. simpl in Ex. inversion Ex. rewrite H, (R i u Eu).
  destruct i as [|i]; simpl in Ey.
  - inversion Ey. change (Z.of_nat 0 - 1) with (-1). rewrite N. ring.
  - rewrite nth_error_map in Ey. destruct (nth_error l i) as [v|] eqn:Ev; [|discriminate]. simpl in Ey. inversion Ey.
    rewrite (R i v Ev). replace (Z.of_nat (S i) - 1) with (Z.of_nat i) by lia. ring.
Qed.

Fixpoint rows (w : Z) (k : nat) (l : list Z) : list Z := match k with O => l | S k => next w (rows w k l) end.

Lemma upto_row m : forall k, is_row (upto k) (rows 1 k (repeat 1 m)).
Proof.
  induction k.
  - apply ones_row. intros i Hi. unfold upto. change (words 0) with [@nil bool]. cbn [sum]. change (down []) with 0.
    replace (0 <=? i) with true by (symmetry; apply Z.leb_le; lia). reflexivity.
  - simpl. apply next_row with (f := upto k); [| |exact IHk].
    + unfold upto. rewrite (sum_ext _ _ (fun _ => 0)); [rewrite sum_const; lia|]. intros w _. pose proof (down_range w).
      replace (down w <=? -1) with false by (symmetry; apply Z.leb_gt; lia). reflexivity.
    + intros a. unfold upto. rewrite sum_words. change (if 1 =? 1 then 1 else 2) with 1. rewrite !Z.mul_1_l.
      f_equal; apply sum_ext; intros w _; f_equal; unfold down; simpl; match goal with |- (?p <=? ?q) = (?r <=? ?s) => destruct (p <=? q) eqn:A, (r <=? s) eqn:B; try reflexivity; rewrite ?Z.leb_le, ?Z.leb_gt in *; lia end.
Qed.

Lemma above_upto k z : above k z = upto k ((Z.of_nat k - z - 1) / 2).
Proof.
  unfold above, upto. apply sum_ext. intros w Hw. apply pow_length in Hw. rewrite walk_down, Hw. f_equal.
  pose proof (Z.div_mod (Z.of_nat k - z - 1) 2 ltac:(lia)). pose proof (Z.mod_pos_bound (Z.of_nat k - z - 1) 2 ltac:(lia)).
  destruct (z <? Z.of_nat k - 2 * down w) eqn:A, (down w <=? (Z.of_nat k - z - 1) / 2) eqn:B; try reflexivity; rewrite ?Z.ltb_lt, ?Z.ltb_ge, ?Z.leb_le, ?Z.leb_gt in *; lia.
Qed.

Lemma alike_pos : forall n t, 0 <= alike n t.
Proof. induction n; intros t; simpl; [lia|]. pose proof (one_pos (same (map (hd false) t) true || same (map (hd false) t) false)). specialize (IHn (map (@tl bool) t)). lia. Qed.

Lemma few_row g m w : (1 <= g)%nat -> w = 2 ^ Z.of_nat g - 2 -> (w =? 1) = false -> forall n, is_row (few g n) (rows w n (repeat 1 m)).
Proof.
  intros Hg W N. induction n.
  - apply ones_row. intros i Hi. unfold few. rewrite (sum_ext _ _ (fun _ => 1)).
    + rewrite sum_const, pow_size. change (size (words 0)) with 1. rewrite Z.pow_1_l by lia. lia.
    + intros t _. simpl. replace (0 <=? i) with true by (symmetry; apply Z.leb_le; lia). reflexivity.
  - simpl. apply next_row with (f := few g n); [| |exact IHn].
    + unfold few. rewrite (sum_ext _ _ (fun _ => 0)); [rewrite sum_const; lia|]. intros t _. pose proof (alike_pos n t).
      replace (alike n t <=? -1) with false by (symmetry; apply Z.leb_gt; lia). reflexivity.
    + intros a. rewrite N, W. apply few_step. exact Hg.
Qed.

(* --- limits for one person --- *)
Definition fits (D : Z) (k : nat) (all : Z) (row : list Z) (z : Z) : bool :=
  let s := Z.of_nat k - z - 1 in (0 <=? s) && match nth_error row (Z.to_nat (s / 2)) with Some u => D * u <=? all | None => false end.

Lemma fits_ok D k m z : fits D k (2 ^ Z.of_nat k) (rows 1 k (repeat 1 m)) z = true -> D * above k z <= 2 ^ Z.of_nat k.
Proof.
  unfold fits. intros H. apply andb_prop in H as [H1 H2]. apply Z.leb_le in H1.
  destruct (nth_error _ _) as [u|] eqn:E; [|discriminate]. apply Z.leb_le in H2. apply upto_row in E. subst u.
  rewrite Z2Nat.id in H2 by (apply Z.div_pos; lia). now rewrite above_upto.
Qed.

(* zs are the limits for k, k + 1, ... places; the limit for k + 1 is also tried with k places, because one may be missing. *)
Fixpoint walk_limits (D : Z) (k : nat) (all : Z) (row : list Z) (zs : list Z) : bool :=
  match zs with
  | [] => true
  | z :: more => if (0 <=? z) && fits D k all row z && match more with z' :: _ => fits D k all row z' | [] => true end
                 then walk_limits D (S k) (2 * all) (next 1 row) more else false
  end.

Lemma walk_limits_ok D m : forall zs k, walk_limits D k (2 ^ Z.of_nat k) (rows 1 k (repeat 1 m)) zs = true -> forall i z, nth_error zs i = Some z ->
  0 <= z /\ D * above (k + i) z <= 2 ^ Z.of_nat (k + i) /\ (i <> O -> D * above (k + i - 1) z <= 2 ^ Z.of_nat (k + i - 1)).
Proof.
  induction zs as [|z0 zs IH]; intros k H i z E; [destruct i; discriminate|].
  simpl in H. destruct (_ && _) eqn:H0 in H; [|discriminate]. rename H into H4. apply andb_prop in H0 as [H H3]. apply andb_prop in H as [H1 H2]. apply Z.leb_le in H1.
  replace (2 * 2 ^ Z.of_nat k) with (2 ^ Z.of_nat (S k)) in H4 by (rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; reflexivity).
  change (next 1 (rows 1 k (repeat 1 m))) with (rows 1 (S k) (repeat 1 m)) in H4.
  destruct i as [|i]; simpl in E.
  - inversion E. subst z0. rewrite Nat.add_0_r. split; [assumption|]. split; [now apply fits_ok with m|easy].
  - destruct (IH (S k) H4 i z E) as (P0 & P1 & P2). replace (k + S i)%nat with (S k + i)%nat by lia. split; [assumption|]. split; [assumption|]. intros _.
    destruct i as [|i]; [|apply P2; discriminate]. replace (S k + 0 - 1)%nat with k by lia. destruct zs; [discriminate|]. simpl in E. inversion E. subst z1. now apply fits_ok with m.
Qed.

Definition check_limits (D : Z) (m : nat) (zs : list Z) : bool :=
  match zs with z :: _ => fits D 31 (2 ^ 31) (rows 1 31 (repeat 1 m)) z && walk_limits D 32 (2 ^ 32) (rows 1 32 (repeat 1 m)) zs | [] => false end.

Lemma check_limits_ok D m zs : 0 <= D -> check_limits D m zs = true -> forall n z, (32 <= n)%nat -> nth_error zs (n - 32) = Some z ->
  forall k, (k <= n)%nat -> D * sum (fun w => one (z <? walk w)) (words k) <= 2 ^ Z.of_nat k.
Proof.
  intros HD H n z Hn E. destruct zs as [|z0 zs]; [discriminate|]. unfold check_limits in H. apply andb_prop in H as [H1 H2].
  destruct (walk_limits_ok D m (z0 :: zs) 32 H2 (n - 32) z E) as (P0 & P1 & P2). replace (32 + (n - 32))%nat with n in * by lia.
  apply limit_rare; auto. destruct (Nat.eq_dec n 32) as [->|N]; [|apply P2; lia].
  simpl in E. inversion E. subst z0. now apply fits_ok with m.
Qed.

Definition D1 := 4000000.        (* one witness: 100 copies * 10 files * 2, in half of 1 in 1,000 *)
Definition D3 := 7000000.        (* three witnesses draw a part each: in most of it, for each part *)
Definition D5 := 12000000.

Lemma limits1_checked : check_limits D1 900 limits1 = true. Proof. vm_cast_no_check (eq_refl true). Qed.
Lemma limits3_checked : check_limits D3 300 limits3 = true. Proof. vm_cast_no_check (eq_refl true). Qed.
Lemma limits5_checked : check_limits D5 200 limits5 = true. Proof. vm_cast_no_check (eq_refl true). Qed.

(* --- how often a group received too little alike --- *)
Fixpoint walk_few (w base : Z) (k : nat) (all : Z) (row : list Z) (zs : list Z) : bool :=
  match zs with
  | [] => true
  | z :: more => if (0 <=? z) && match nth_error row (Z.to_nat z) with Some u => 1000 * u <=? 5 * all | None => false end
                 then walk_few w base (S k) (base * all) (next w row) more else false
  end.

Lemma walk_few_ok g m w : (1 <= g)%nat -> w = 2 ^ Z.of_nat g - 2 -> (w =? 1) = false -> forall zs k,
  walk_few w (2 ^ Z.of_nat g) k ((2 ^ Z.of_nat g) ^ Z.of_nat k) (rows w k (repeat 1 m)) zs = true ->
  forall i z, nth_error zs i = Some z -> 1000 * few g (k + i) z <= 5 * (2 ^ Z.of_nat g) ^ Z.of_nat (k + i).
Proof.
  intros Hg W N. induction zs as [|z0 zs IH]; intros k H i z E; [destruct i; discriminate|].
  simpl in H. destruct (_ && _) eqn:H0 in H; [|discriminate]. rename H into H3. apply andb_prop in H0 as [H1 H2]. apply Z.leb_le in H1.
  destruct i as [|i]; simpl in E.
  - inversion E. subst z0. rewrite Nat.add_0_r. destruct (nth_error _ _) as [u|] eqn:Eu; [|discriminate]. apply Z.leb_le in H2.
    apply (few_row g m w Hg W N) in Eu. rewrite Z2Nat.id in Eu by assumption. now subst u.
  - replace (k + S i)%nat with (S k + i)%nat by lia. apply IH; [|assumption].
    replace ((2 ^ Z.of_nat g) ^ Z.of_nat (S k)) with (2 ^ Z.of_nat g * (2 ^ Z.of_nat g) ^ Z.of_nat k); [exact H3|].
    rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia. reflexivity.
Qed.

Lemma two_limits : walk_few 2 4 160 (4 ^ 160) (rows 2 160 (repeat 1 230)) (skipn 128 limits1) = true. Proof. vm_cast_no_check (eq_refl true). Qed.
Lemma two_alike : walk_few 2 4 83 (4 ^ 83) (rows 2 83 (repeat 1 30)) (repeat 29 1918) = true. Proof. vm_cast_no_check (eq_refl true). Qed.
Lemma three_alike : walk_few 6 8 204 (8 ^ 204) (rows 6 204 (repeat 1 36)) (repeat 35 1797) = true. Proof. vm_cast_no_check (eq_refl true). Qed.

(* --- the statements --- *)
Lemma skip_nth A (l : list A) k i : nth_error (skipn k l) i = nth_error l (k + i).
Proof. revert l. induction k; intros l; [reflexivity|]. destruct l; [destruct i; reflexivity|apply IHk]. Qed.

Section Document.
Variables (n : nat) (limit : Z).
Hypothesis small : (32 <= n)%nat.
Hypothesis limit_is : nth_error limits1 (n - 32) = Some limit.      (* so n is at most 2,000, the length of the list *)

(* The rule for look h (0, 1, 2, ...): the limits above for the first ten files, then the count itself, 16 times as strict with each block. *)
Definition block (h : nat) : Z := 16 ^ Z.of_nat (stage (S (h - 10)) (h - 10) 0).
Definition one_rule (h k : nat) (e : Z) : bool := if (h <? 10)%nat then limit <? e else group_rule (later1 * block h) k e.
Definition two_rule (h : nat) : nat -> Z -> bool := group_rule (if (h <? 10)%nat then odds2 else later2 * block h).
Definition three_rule (h : nat) : nat -> Z -> bool := group_rule (if (h <? 10)%nat then odds3 else later3 * block h).
Definition any_report (ones_ pairs threes : list (list bool)) (h : nat) (x : list (list bool)) (y : list (option bool)) : bool :=
  reported (one_rule h) ones_ x y || reported (two_rule h) pairs x y || reported (three_rule h) threes x y.

Lemma early h : (0 <= h < 0 + 10)%nat -> (h <? 10)%nat = true. Proof. intros H. apply Nat.ltb_lt. lia. Qed.

Lemma block_is j a : (10 + blocks j 0 <= a < 10 + blocks (S j) 0)%nat -> (a <? 10)%nat = false /\ block a = 16 ^ Z.of_nat j.
Proof.
  intros H. split; [apply Nat.ltb_ge; lia|]. unfold block. f_equal. f_equal. pose proof (blocks_far j 0). rewrite (stage_ok j); [reflexivity|lia|lia].
Qed.

Lemma later_strict m D (P : nat -> nat -> Z -> bool) : 0 <= D -> (forall h, (h <? 10)%nat = false -> P h = group_rule (D * block h)) -> strict n 10 m D P.
Proof.
  intros HD HP j a Hj Ha k Hk. destruct (block_is j a Ha) as [L B]. rewrite (HP a L), B. apply group_rule_rare.
  apply Z.mul_nonneg_nonneg; [assumption|]. apply Z.pow_nonneg. lia.
Qed.

(* tell: what each person's program tells the server, any one yes or no about their own draw.
   strat: how the adversary makes the next file from that and from everything it was told about every file before.
   reply, ends, report: see `search` in PersonalCopies.v. looks: how many files are compared; there is no limit.
   ones_, pairs, threes: the innocent people, and the groups of two and three of them. *)
Theorem wrong_report tell (A : Type) strat reply ends report ones_ pairs threes looks :
  (forall t seen, length (strat t seen) = n) ->
  (forall h x y, report h x y = true -> any_report ones_ pairs threes h x y = true) ->
  (forall m, In m ones_ -> length m = length tell /\ members m = 1%nat) -> size ones_ <= 100 ->
  (forall m, In m pairs -> length m = length tell /\ members m = 2%nat) -> size pairs <= 4950 ->
  (forall m, In m threes -> length m = length tell /\ members m = 3%nat) -> size threes <= 161700 ->
  1000 * sum (fun x => one (search tell A strat reply ends report looks 0 [] x)) (all_draws n tell) <= size (all_draws n tell).
Proof.
  intros Hs Hr M1 S1 M2 S2 M3 S3. set (choose := chosen A strat reply).
  assert (Hc : forall t h, length (choose t h) = n) by (intros; apply Hs).
  destruct (nobody_innocent n tell choose Hc 10 0 D1 odds2 odds3 one_rule two_rule three_rule ones_ pairs threes) as (a & b & c & A1 & B1 & C1 & T1); auto;
    try (unfold D1, odds2, odds3; lia).
  { intros i Hi. unfold one_rule. rewrite (early i Hi). apply (check_limits_ok D1 900 limits1); [unfold D1; lia|exact limits1_checked|assumption|assumption]. }
  { intros i Hi k _. unfold two_rule. rewrite (early i Hi). apply group_rule_rare. unfold odds2. lia. }
  { intros i Hi k _. unfold three_rule. rewrite (early i Hi). apply group_rule_rare. unfold odds3. lia. }
  destruct (nobody_later n tell choose Hc 10 looks later1 later2 later3 one_rule two_rule three_rule ones_ pairs threes) as (a' & b' & c' & A2 & B2 & C2 & T2); auto;
    try (unfold later1, later2, later3; lia).
  { apply later_strict; [unfold later1; lia|]. intros h L. unfold one_rule. now rewrite L. }
  { apply later_strict; [unfold later2; lia|]. intros h L. unfold two_rule. now rewrite L. }
  { apply later_strict; [unfold later3; lia|]. intros h L. unfold three_rule. now rewrite L. }
  change (fun (i : nat) (x : list (list bool)) (y : list (option bool)) => reported (one_rule i) ones_ x y || reported (two_rule i) pairs x y || reported (three_rule i) threes x y)
    with (any_report ones_ pairs threes) in T1, T2.
  assert (T : sum (fun x => one (search tell A strat reply ends report looks 0 [] x)) (all_draws n tell) <= (a + b + c) + (a' + b' + c')).
  { eapply Z.le_trans; [|apply Z.add_le_mono; [exact T1|exact T2]]. rewrite <- sum_add. apply sum_le. intros x _.
    eapply Z.le_trans; [apply (answers_do_not_help tell A strat reply ends report (any_report ones_ pairs threes) x Hr looks 0)|]. fold choose.
    eapply Z.le_trans; [apply (game_more tell choose _ x looks (10 + blocks looks 0) 0); pose proof (blocks_far looks 0); lia|].
    rewrite game_app. change (0 + 10)%nat with 10%nat. apply one_or. }
  assert (P : 0 <= size (all_draws n tell)) by (apply sum_pos; intros; lia).
  set (O := size (all_draws n tell)) in *. change (Z.of_nat 10) with 10 in *.
  assert (size ones_ * 2 * O <= 200 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  assert (size pairs * 4 * O <= 19800 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  assert (size threes * 8 * O <= 1293600 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  replace (10 * size ones_ * 2 * O) with (10 * (size ones_ * 2 * O)) in A1 by ring.
  replace (10 * size pairs * 4 * O) with (10 * (size pairs * 4 * O)) in B1 by ring.
  replace (10 * size threes * 8 * O) with (10 * (size threes * 8 * O)) in C1 by ring.
  unfold D1, odds2, odds3 in A1, B1, C1. unfold later1, later2, later3 in A2, B2, C2.
  apply Z.le_trans with (1000 * ((a + b + c) + (a' + b' + c'))); [apply Z.mul_le_mono_nonneg_l; [lia|exact T]|]. lia.
Qed.

(* One person: found as long as fewer than (n - limit) / 2 places were changed. *)
Theorem one_named y z w : length y = length z -> length z = n -> made z [w] -> limit < Z.of_nat n - changed y z -> limit < score y w.
Proof.
  intros L N M H. pose proof (change_costs y z [w] L) as C. destruct (made_stat z [w] M) as [E _]. rewrite E in C. cbn [snd] in C.
  assert (A : forall k w, alike k [w] = Z.of_nat k).
  { clear. induction k; intros w; [reflexivity|]. simpl alike. rewrite IHk, Nat2Z.inj_succ. unfold same. destruct (hd false w); simpl; lia. }
  rewrite A, N in C. unfold score. lia.
Qed.

Lemma two_of t : In t (pow (words n) 2) -> exists a b, t = [a; b].
Proof. intros H. apply pow_length in H. destruct t as [|a [|b [|? ?]]]; try discriminate. eauto. Qed.

(* Two people who make one copy out of theirs (mix): in how many of all draws neither of them is named. *)
Theorem two_named mix : (160 <= n)%nat -> (forall t, In t (pow (words n) 2) -> length (mix t) = n /\ made (mix t) t) ->
  1000 * sum (fun t => one (forallb (fun w => score (mix t) w <=? limit) t)) (pow (words n) 2) <= 5 * size (pow (words n) 2).
Proof.
  intros Hn HM. apply Z.le_trans with (1000 * few 2 n limit).
  - apply Z.mul_le_mono_nonneg_l; [lia|]. apply sum_le. intros t Ht. destruct (HM t Ht) as [L M]. destruct (two_of t Ht) as (a & b & ->).
    destruct (alike n [a; b] <=? limit) eqn:A; [destruct (forallb _ _); simpl; lia|]. apply Z.leb_gt in A.
    assert (Z0 : forall y, changed y y = 0) by (induction y as [|[[]|] y IH]; simpl; lia).
    destruct (one_of_two (mix [a; b]) (mix [a; b]) a b limit eq_refl M) as [Q|Q]; [rewrite L, Z0; lia| |];
      apply Z.leb_gt in Q; simpl; rewrite Q; simpl; rewrite ?andb_false_r; simpl; lia.
  - rewrite pow_size, words_size.
    replace ((2 ^ Z.of_nat n) ^ Z.of_nat 2) with ((2 ^ Z.of_nat 2) ^ Z.of_nat n) by (rewrite <- !Z.pow_mul_r by lia; f_equal; lia).
    replace n with (160 + (n - 160))%nat by lia. apply (walk_few_ok 2 230 2 ltac:(lia) eq_refl eq_refl _ 160 two_limits).
    rewrite skip_nth. replace (128 + (n - 160))%nat with (n - 32)%nat by lia. exact limit_is.
Qed.
End Document.

Lemma group_reported g odds n a (mix : list (list bool) -> list (option bool)) : odds <= 2 ^ (a + 1) -> 0 <= a ->
  (forall t, In t (pow (words n) g) -> length (mix t) = n /\ made (mix t) t) ->
  sum (fun t => one (negb (let (k, e) := stat (mix t) t in group_rule odds k e))) (pow (words n) g) <= few g n a.
Proof.
  intros HO Ha HM. apply sum_le. intros t Ht. destruct (HM t Ht) as [L M].
  destruct (alike n t <=? a) eqn:A; [destruct (negb _); simpl; lia|]. apply Z.leb_gt in A.
  rewrite (group_found odds (mix t) t M); [simpl; lia|]. rewrite L. apply Z.le_trans with (1 := HO). apply Z.pow_le_mono_r; lia.
Qed.

Lemma powers n g : (2 ^ Z.of_nat g) ^ Z.of_nat n = size (pow (words n) g).
Proof. rewrite pow_size, words_size, <- !Z.pow_mul_r by lia. f_equal. lia. Qed.

(* The same two people, named together: "at least one of these two copies was used". *)
Theorem pair_reported n mix : (83 <= n <= 2000)%nat -> (forall t, In t (pow (words n) 2) -> length (mix t) = n /\ made (mix t) t) ->
  1000 * sum (fun t => one (negb (let (k, e) := stat (mix t) t in group_rule odds2 k e))) (pow (words n) 2) <= 5 * size (pow (words n) 2).
Proof.
  intros Hn HM. apply Z.le_trans with (1000 * few 2 n 29).
  - apply Z.mul_le_mono_nonneg_l; [lia|]. apply group_reported; auto; [|lia]. unfold odds2. vm_compute. discriminate.
  - rewrite <- powers. replace n with (83 + (n - 83))%nat by lia. apply (walk_few_ok 2 30 2 ltac:(lia) eq_refl eq_refl _ 83 two_alike).
    apply nth_error_repeat. lia.
Qed.

Theorem three_reported n mix : (204 <= n <= 2000)%nat -> (forall t, In t (pow (words n) 3) -> length (mix t) = n /\ made (mix t) t) ->
  1000 * sum (fun t => one (negb (let (k, e) := stat (mix t) t in group_rule odds3 k e))) (pow (words n) 3) <= 5 * size (pow (words n) 3).
Proof.
  intros Hn HM. apply Z.le_trans with (1000 * few 3 n 35).
  - apply Z.mul_le_mono_nonneg_l; [lia|]. apply group_reported; auto; [|lia]. unfold odds3. vm_compute. discriminate.
  - rewrite <- powers. replace n with (204 + (n - 204))%nat by lia. apply (walk_few_ok 3 36 6 ltac:(lia) eq_refl eq_refl _ 204 three_alike).
    apply nth_error_repeat. lia.
Qed.

(* No axiom and no unproven step is left: the checker prints "Closed under the global context" for each. *)
Print Assumptions wrong_report.
Print Assumptions one_named.
Print Assumptions one_of_two.
Print Assumptions two_named.
Print Assumptions pair_reported.
Print Assumptions three_reported.
