(* People who mix whole copies are always found: with 111 places two of them, with 379 places three. No chance is involved: it holds for
   every draw and for every way to mix, also if they know each other's copies.

   Named.v protects everybody whose copy was not used, because each person in a report has to explain places that the others cannot. This file
   says what that rule still finds. "Found" means that at least one of those who mixed is named alone, or two of them, or all three, together. *)
From Coq Require Import ZArith List Lia Bool.
Import ListNotations.
Require Import PersonalCopies Limits Numbers Named.
Open Scope Z_scope.

(* What the program asks about x, one person in a group: does x explain what all the others cannot? *)
Definition explains (odds : Z) (y : list (option bool)) (x : list bool) (others : list (list bool)) : bool :=
  let (k, e) := stat (unexplained others y) [x] in group_rule odds k e.

(* Places at which the copy says something else than all of these received. *)
Fixpoint wrong (y : list (option bool)) (t : list (list bool)) : nat :=
  match y with
  | [] => O
  | o :: y => ((match o with Some v => if same (map (hd false) t) (negb v) then 1 else 0 | None => 0 end) + wrong y (map (@tl bool) t))%nat
  end.

Lemma score_wrong : forall y t a, made y t -> score y a = Z.of_nat (length y) - 2 * Z.of_nat (wrong y [a]).
Proof.
  unfold score. induction y as [|o y IH]; intros t a M; [reflexivity|]. destruct o as [v|]; [|destruct M]. destruct M as [_ M].
  specialize (IH _ (tl a) M). simpl stat. simpl wrong. simpl length. destruct (stat y [tl a]) as [k e]. simpl in IH.
  unfold same. destruct v, (hd false a); simpl; lia.
Qed.

Definition miss (o : option bool) (t : list (list bool)) : bool := match o with Some v => same (map (hd false) t) (negb v) | None => false end.
Lemma wrong_step o y t : wrong (o :: y) t = ((if miss o t then 1 else 0) + wrong y (map (@tl bool) t))%nat.
Proof. destruct o; reflexivity. Qed.
Lemma unexplained_step o y r : unexplained r (o :: y) = (if miss o r then o else None) :: unexplained (map (@tl bool) r) y.
Proof. destruct o; reflexivity. Qed.
Lemma miss_more o a r : miss o (a :: r) = match o with Some v => Bool.eqb (negb v) (hd false a) | None => false end && miss o r.
Proof. destruct o; reflexivity. Qed.
Lemma stat_one o y a : stat (o :: y) [a] = let (k, e) := stat y [tl a] in match o with None => (k, e) | Some v => (S k, if Bool.eqb (negb v) (hd false a) then e - 1 else e + 1) end.
Proof. unfold same. simpl. destruct (stat y [tl a]) as [k e]. destruct o as [v|]; [|reflexivity]. unfold same. simpl. destruct v, (hd false a); reflexivity. Qed.

Lemma test_wrong : forall y a r, r <> [] ->
  stat (unexplained r y) [a] = (wrong y r, Z.of_nat (wrong y r) - 2 * Z.of_nat (wrong y (a :: r))) /\ (wrong y (a :: r) <= wrong y r)%nat.
Proof.
  induction y as [|o y IH]; intros a r Hr; [simpl; split; [reflexivity|lia]|].
  assert (Hr' : map (@tl bool) r <> []) by (destruct r; [easy|discriminate]).
  destruct (IH (tl a) _ Hr') as [E L]. clear IH.
  rewrite unexplained_step, stat_one, !wrong_step, miss_more, E. change (map (@tl bool) (a :: r)) with (tl a :: map (@tl bool) r).
  destruct (miss o r) eqn:M.
  - destruct o as [v|]; [|discriminate M]. rewrite andb_true_r. destruct (Bool.eqb (negb v) (hd false a)); split; try lia; f_equal; lia.
  - rewrite andb_false_r. split; [f_equal; lia|lia].
Qed.

Lemma made_wrong : forall y t, made y t -> wrong y t = O.
Proof. induction y as [|o y IH]; intros t M; [reflexivity|]. destruct o; [|destruct M]. destruct M as [H M]. simpl. now rewrite H, IH. Qed.

(* --- the numbers --- *)
Lemma upto_more k s s' : s <= s' -> upto k s <= upto k s'.
Proof. intros H. apply sum_le. intros w _. destruct (down w <=? s) eqn:A, (down w <=? s') eqn:B; rewrite ?Z.leb_le, ?Z.leb_gt in *; simpl; lia. Qed.

Lemma upto_none k : upto k 0 = 1.
Proof.
  induction k; [reflexivity|]. unfold upto in *. rewrite sum_words, (sum_ext _ (fun w => one (down (false :: w) <=? 0)) (fun _ => 0)).
  - rewrite sum_const, <- IHk. simpl. apply sum_ext. intros w _. reflexivity.
  - intros w _. pose proof (down_range w). unfold down in *. simpl. destruct (1 + _ <=? 0) eqn:A; [apply Z.leb_le in A; lia|reflexivity].
Qed.

Lemma rule_upto D k s : group_rule D k (Z.of_nat k - 2 * s) = (D * upto k s <=? 2 ^ Z.of_nat k).
Proof. unfold group_rule. replace (Z.of_nat k - (Z.of_nat k - 2 * s)) with (s * 2) by lia. now rewrite Z.div_mul. Qed.

Lemma clean_passes D a k : D <= 2 ^ Z.of_nat a -> (a <= k)%nat -> group_rule D k (Z.of_nat k - 2 * Z.of_nat 0) = true.
Proof. intros H L. rewrite rule_upto, upto_none, Z.mul_1_r. apply Z.leb_le. apply Z.le_trans with (1 := H). apply Z.pow_le_mono_r; lia. Qed.

(* 35 slips are no accident any more from 141 places on. *)
Lemma slips_checked : walk_limits odds2 141 (2 ^ 141) (rows 1 141 (repeat 1 40)) (map (fun i => Z.of_nat (141 + i) - 71) (seq 0 1860)) = true.
Proof. vm_cast_no_check (eq_refl true). Qed.

Lemma slips_pass k s : (141 <= k <= 2000)%nat -> (s <= 35)%nat -> group_rule odds2 k (Z.of_nat k - 2 * Z.of_nat s) = true.
Proof.
  intros Hk Hs. rewrite rule_upto. apply Z.leb_le.
  destruct (walk_limits_ok odds2 40 _ 141 slips_checked (k - 141) (Z.of_nat k - 71)) as (_ & P & _).
  { rewrite nth_error_map, nth_error_nth' with (d := O) by (rewrite seq_length; lia). rewrite seq_nth by lia. simpl option_map. do 2 f_equal. lia. }
  replace (141 + (k - 141))%nat with k in P by lia. rewrite above_upto in P. replace (Z.of_nat k - (Z.of_nat k - 71) - 1) with 70 in P by lia. change (70 / 2) with 35 in P.
  apply Z.le_trans with (2 := P). apply Z.mul_le_mono_nonneg_l; [unfold odds2; lia|]. apply upto_more. lia.
Qed.

(* Whoever is not named alone, with so many places, is wrong at more than ... of them. *)
Fixpoint gap (need n : Z) (zs : list Z) : bool := match zs with [] => true | z :: more => (need <=? n - z) && gap need (n + 1) more end.
Lemma gap_ok need : forall zs n, gap need n zs = true -> forall i z, nth_error zs i = Some z -> need <= n + Z.of_nat i - z.
Proof.
  induction zs as [|a zs IH]; intros n H i z E; [destruct i; discriminate|]. simpl in H. apply andb_prop in H as [H1 H2]. apply Z.leb_le in H1.
  destruct i; simpl in E; [inversion E; subst; lia|]. specialize (IH (n + 1) H2 i z E). lia.
Qed.
Lemma gap_two : gap 59 111 (skipn 79 limits1) = true. Proof. vm_cast_no_check (eq_refl true). Qed.
Lemma gap_three : gap 281 379 (skipn 347 limits1) = true. Proof. vm_cast_no_check (eq_refl true). Qed.

Lemma wrong_at_least y t a limit (m : nat) : made y t -> 2 * Z.of_nat m - 1 <= Z.of_nat (length y) - limit -> score y a <= limit -> (m <= wrong y [a])%nat.
Proof. intros M G S. rewrite (score_wrong y t a M) in S. lia. Qed.

Lemma wrong_fewer : forall y t u, (forall w, In w t -> In w u) -> (wrong y u <= wrong y t)%nat.
Proof.
  induction y as [|o y IH]; intros t u H; [simpl; lia|]. simpl. apply Nat.add_le_mono.
  - destruct o as [v|]; [|lia]. destruct (same (map (hd false) u) (negb v)) eqn:E; [|lia]. replace (same (map (hd false) t) (negb v)) with true; [lia|].
    symmetry. unfold same in *. rewrite forallb_forall in *. intros c Hc. apply in_map_iff in Hc as (w & <- & Hw). apply E, in_map. auto.
  - apply IH. intros w Hw. apply in_map_iff in Hw as (x & <- & Hx). apply in_map. auto.
Qed.

Lemma wrong_length : forall y t, (wrong y t <= length y)%nat.
Proof. induction y as [|o y IH]; intros t; [simpl; lia|]. simpl. specialize (IH (map (@tl bool) t)). destruct o as [v|]; [destruct (same _ _)|]; lia. Qed.

Lemma explained odds y x r k s : r <> [] -> wrong y r = k -> wrong y (x :: r) = s -> group_rule odds k (Z.of_nat k - 2 * Z.of_nat s) = true -> explains odds y x r = true.
Proof. intros Hr <- <- H. unfold explains. destruct (test_wrong y x r Hr) as [-> _]. exact H. Qed.

Section Whole.
Variables (n : nat) (limit : Z).
Hypothesis limit_is : nth_error limits1 (n - 32) = Some limit.

Theorem two_always y a b : (111 <= n <= 2000)%nat -> length y = n -> made y [a; b] ->
  limit < score y a \/ limit < score y b \/ explains odds2 y a [b] && explains odds2 y b [a] = true.
Proof.
  intros Hn L M. destruct (Z_lt_le_dec limit (score y a)) as [|A]; [now left|]. destruct (Z_lt_le_dec limit (score y b)) as [|B]; [now right; left|]. right; right.
  assert (G : 59 <= Z.of_nat (length y) - limit).
  { pose proof (gap_ok _ _ _ gap_two (n - 111) limit) as G. rewrite skip_nth in G. replace (79 + (n - 111))%nat with (n - 32)%nat in G by lia. specialize (G limit_is). lia. }
  apply (wrong_at_least y [a; b] _ limit 30 M ltac:(lia)) in A, B.
  pose proof (made_wrong y _ M) as W. pose proof (wrong_fewer y [a; b] [b; a] ltac:(simpl; tauto)).
  apply andb_true_intro. split; eapply explained; try reflexivity; try discriminate.
  - rewrite W. apply (clean_passes _ 30); [unfold odds2; vm_compute; discriminate|assumption].
  - replace (wrong y [b; a]) with O by lia. apply (clean_passes _ 30); [unfold odds2; vm_compute; discriminate|assumption].
Qed.

(* Two of the three together, if at only a few places the third is the only one who explains the copy. *)
Lemma pair_of y a b : (141 <= wrong y [a])%nat -> (141 <= wrong y [b])%nat -> (length y <= 2000)%nat -> (wrong y [a; b] <= 35)%nat ->
  explains odds2 y a [b] && explains odds2 y b [a] = true.
Proof.
  intros A B L S. pose proof (wrong_fewer y [a; b] [b; a] ltac:(simpl; tauto)). pose proof (wrong_length y [a]). pose proof (wrong_length y [b]).
  apply andb_true_intro. split; eapply explained; try reflexivity; try discriminate; apply slips_pass; lia.
Qed.

Theorem three_always y a b c : (379 <= n <= 2000)%nat -> length y = n -> made y [a; b; c] ->
  limit < score y a \/ limit < score y b \/ limit < score y c \/
  explains odds2 y a [b] && explains odds2 y b [a] = true \/ explains odds2 y a [c] && explains odds2 y c [a] = true \/ explains odds2 y b [c] && explains odds2 y c [b] = true \/
  explains odds3 y a [b; c] && (explains odds3 y b [a; c] && explains odds3 y c [a; b]) = true.
Proof.
  intros Hn L M. destruct (Z_lt_le_dec limit (score y a)) as [|A]; [tauto|]. destruct (Z_lt_le_dec limit (score y b)) as [|B]; [tauto|].
  destruct (Z_lt_le_dec limit (score y c)) as [|C]; [tauto|]. do 3 right.
  assert (G : 281 <= Z.of_nat (length y) - limit).
  { pose proof (gap_ok _ _ _ gap_three (n - 379) limit) as G. rewrite skip_nth in G. replace (347 + (n - 379))%nat with (n - 32)%nat in G by lia. specialize (G limit_is). lia. }
  apply (wrong_at_least y [a; b; c] _ limit 141 M ltac:(lia)) in A, B, C.
  destruct (le_lt_dec (wrong y [a; b]) 35); [left; apply pair_of; auto; lia|]. destruct (le_lt_dec (wrong y [a; c]) 35); [right; left; apply pair_of; auto; lia|].
  destruct (le_lt_dec (wrong y [b; c]) 35); [right; right; left; apply pair_of; auto; lia|]. do 3 right.
  pose proof (made_wrong y _ M) as W. pose proof (wrong_fewer y [a; b; c] [b; a; c] ltac:(simpl; tauto)). pose proof (wrong_fewer y [a; b; c] [c; a; b] ltac:(simpl; tauto)).
  assert (P : forall x r, r <> [] -> (36 <= wrong y r)%nat -> wrong y (x :: r) = O -> explains odds3 y x r = true).
  { intros x r Hr K S. eapply explained; [assumption|reflexivity|exact S|]. apply (clean_passes _ 36); [unfold odds3; vm_compute; discriminate|assumption]. }
  rewrite !P; try reflexivity; try discriminate; lia.
Qed.
End Whole.

Print Assumptions two_always.
Print Assumptions three_always.
