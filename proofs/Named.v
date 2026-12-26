(* Nobody innocent is named at all, also not beside somebody who leaked.

   wrong_report (Numbers.v) counts a report as wrong only if none of the named copies was used. Here every person outside the
   attacker's group is protected: a report may name somebody only if their OWN copy passes a test of its own. The test may look at places that
   were picked with the help of what everybody else received, for example the places where the others in the report cannot explain the file.
   Nothing else about that choice is used, so the theorem holds for every such rule. *)
From Coq Require Import ZArith List Lia Bool.
Import ListNotations.
Require Import PersonalCopies Limits Numbers.
Open Scope Z_scope.

Definition rest (m : list bool) (x : list (list bool)) : list (list bool) := select (map negb m) x.

Lemma select_rest A : forall m (t r : list A), length t = members m -> length r = others m -> select (map negb m) (merge m t r) = r.
Proof.
  unfold others. induction m as [|b m IH]; intros t r Ht Hr; [destruct r; [reflexivity|discriminate]|].
  simpl map in *. rewrite members_cons in Ht, Hr. destruct b; simpl in *.
  - destruct t; [discriminate|]. simpl. apply IH; auto.
  - destruct r; [discriminate|]. simpl. f_equal. apply IH; auto.
Qed.

Section Named.
Variable n : nat.
Variable tell : list (list bool -> bool).

(* As one_group, but which places are read may also depend on the copies of all the others. *)
Lemma one_test D P m (read : list bool -> list (list bool) -> list (option bool)) :
  0 <= D -> length m = length tell -> (1 <= members m)%nat -> (forall h r, length (read h r) = n) ->
  (forall k, (k <= n)%nat -> D * sum (fun w => one (P k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun x => one (let (k, e) := stat (read (tells tell x) (rest m x)) (select m x) in P k e)) (all_draws n tell) <= 2 ^ Z.of_nat (members m) * size (all_draws n tell).
Proof.
  intros HD Hm Hg Hc H. unfold all_draws, rest. rewrite <- Hm, merge_sum, <- sum_scale.
  set (g := members m) in *. set (B := (2 ^ Z.of_nat g) ^ Z.of_nat n).
  assert (S0 : size (pow (words n) (length m)) = B * size (pow (words n) (others m))).
  { rewrite !pow_size, words_size. unfold B. rewrite <- !Z.pow_mul_r by lia. rewrite <- Z.pow_add_r by lia. f_equal.
    assert (length m = g + others m)%nat; [|nia].
    unfold g, others. clear. induction m as [|b m IH]; [reflexivity|]. simpl map. rewrite !members_cons. simpl length. destruct b; simpl; lia. }
  rewrite S0.
  replace (2 ^ Z.of_nat g * (B * size (pow (words n) (others m)))) with (sum (fun _ : list (list bool) => 2 ^ Z.of_nat g * B) (pow (words n) (others m)))
    by (rewrite sum_const; lia).
  apply sum_le. intros r Hr. apply pow_length in Hr.
  set (A := fun h => read (merge m h (tells (select (map negb m) tell) r)) r).
  apply Z.le_trans with (D * sum (fun t => sum (fun h => one (let (k, e) := stat (A h) t in P k e)) (words g)) (pow (words n) g)).
  - apply Z.mul_le_mono_nonneg_l; [assumption|]. apply sum_le. intros t Ht. apply pow_length in Ht.
    rewrite select_merge, select_rest, tells_merge by auto. fold (A (tells (select m tell) t)).
    apply (sum_member _ (fun h => one (let (k, e) := stat (A h) t in P k e))); [intros; apply one_pos|].
    replace g with (length (tells (select m tell) t)); [apply all_words|].
    rewrite tells_length; [assumption|]. rewrite Ht. apply select_length. now symmetry.
  - rewrite sum_swap, <- sum_scale.
    replace (2 ^ Z.of_nat g * B) with (sum (fun _ : list bool => B) (words g)) by (rewrite sum_const, words_size; lia).
    apply sum_le. intros h _. unfold B. rewrite <- (Hc (merge m h (tells (select (map negb m) tell) r)) r). fold (A h).
    apply rare; auto. unfold A. rewrite Hc. exact H.
Qed.


Variable choose : list bool -> nat -> list (option bool).
Hypothesis choose_length : forall t h, length (choose t h) = n.

(* A test: whose copy (the mask), and which places of the file are looked at, given the copies of all the others and the file. *)
Definition test : Type := (list bool * (list (list bool) -> list (option bool) -> list (option bool)))%type.
Definition good (g : nat) (t : test) : Prop :=
  length (fst t) = length tell /\ members (fst t) = g /\ forall r y, length y = n -> length (snd t r y) = n.
Definition supported (P : nat -> Z -> bool) (ts : list test) (x : list (list bool)) (y : list (option bool)) : bool :=
  existsb (fun t => let (k, e) := stat (snd t (rest (fst t) x) y) (select (fst t) x) in P k e) ts.

Lemma named_union D g P ms : 0 <= D -> (1 <= g)%nat -> (forall t, In t ms -> good g t) ->
  forall looks h, (forall i, (h <= i < h + looks)%nat -> forall k, (k <= n)%nat -> D * sum (fun w => one (P i k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun x => one (game tell choose (fun i => supported (P i) ms) looks h x)) (all_draws n tell) <= Z.of_nat looks * size ms * 2 ^ Z.of_nat g * size (all_draws n tell).
Proof.
  intros HD Hg Hm. induction looks; intros h H; [simpl; rewrite sum_const; lia|].
  assert (U : D * sum (fun x => one (supported (P h) ms x (choose (tells tell x) h))) (all_draws n tell) <= size ms * 2 ^ Z.of_nat g * size (all_draws n tell)).
  { specialize (H h ltac:(lia)). clear IHlooks. unfold supported. induction ms as [|m ms IH]; [simpl; rewrite sum_const; unfold size; simpl; lia|].
    destruct (Hm m (or_introl eq_refl)) as (L & G & F).
    assert (O1 : D * sum (fun x => one (let (k, e) := stat (snd m (rest (fst m) x) (choose (tells tell x) h)) (select (fst m) x) in P h k e)) (all_draws n tell) <= 2 ^ Z.of_nat g * size (all_draws n tell)).
    { rewrite <- G. apply (one_test D (P h) (fst m) (fun t r => snd m r (choose t h))); auto; lia. }
    assert (O2 := IH (fun m' Hm' => Hm m' (or_intror Hm'))).
    assert (sum (fun x => one (existsb (fun m => let (k, e) := stat (snd m (rest (fst m) x) (choose (tells tell x) h)) (select (fst m) x) in P h k e) (m :: ms))) (all_draws n tell)
            <= sum (fun x => one (let (k, e) := stat (snd m (rest (fst m) x) (choose (tells tell x) h)) (select (fst m) x) in P h k e)
                             + one (existsb (fun m => let (k, e) := stat (snd m (rest (fst m) x) (choose (tells tell x) h)) (select (fst m) x) in P h k e) ms)) (all_draws n tell)).
    { apply sum_le. intros x _. apply one_or. }
    rewrite sum_add in H0. unfold size at 1. simpl. fold (size ms).
    apply Z.le_trans with (2 ^ Z.of_nat g * size (all_draws n tell) + size ms * 2 ^ Z.of_nat g * size (all_draws n tell)); [|apply Z.eq_le_incl; ring].
    eapply Z.le_trans; [apply Z.mul_le_mono_nonneg_l; [assumption|exact H0]|]. rewrite Z.mul_add_distr_l. lia. }
  assert (sum (fun x => one (game tell choose (fun i => supported (P i) ms) (S looks) h x)) (all_draws n tell)
          <= sum (fun x => one (supported (P h) ms x (choose (tells tell x) h)) + one (game tell choose (fun i => supported (P i) ms) looks (S h) x)) (all_draws n tell)).
  { apply sum_le. intros x _. simpl. destruct (supported (P h) ms x _); simpl; [pose proof (one_pos (game tell choose (fun i => supported (P i) ms) looks (S h) x)); lia|lia]. }
  rewrite sum_add in H0. specialize (IHlooks (S h) (fun i Hi => H i ltac:(lia))). rewrite Nat2Z.inj_succ. unfold Z.succ.
  apply Z.le_trans with (size ms * 2 ^ Z.of_nat g * size (all_draws n tell) + Z.of_nat looks * size ms * 2 ^ Z.of_nat g * size (all_draws n tell)); [|apply Z.eq_le_incl; ring].
  eapply Z.le_trans; [apply Z.mul_le_mono_nonneg_l; [assumption|exact H0]|]. rewrite Z.mul_add_distr_l. lia.
Qed.

Lemma named_blocks D g P ms : 0 <= D -> (1 <= g)%nat -> (forall t, In t ms -> good g t) ->
  forall m i h, (forall j a, (j < m)%nat -> (h + blocks j i <= a < h + blocks (S j) i)%nat -> forall k, (k <= n)%nat ->
                  D * 16 ^ Z.of_nat (i + j) * sum (fun w => one (P a k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  3 * (D * 16 ^ Z.of_nat i) * sum (fun x => one (game tell choose (fun a => supported (P a) ms) (blocks m i) h x)) (all_draws n tell)
    <= 800 * 10 ^ Z.of_nat i * (size ms * 2 ^ Z.of_nat g * size (all_draws n tell)).
Proof.
  intros HD Hg Hm. set (K := size ms * 2 ^ Z.of_nat g * size (all_draws n tell)).
  assert (HK : 0 <= K).
  { unfold K. repeat apply Z.mul_nonneg_nonneg; try (apply sum_pos; intros; lia). apply Z.pow_nonneg. lia. }
  assert (blocks_end : forall j i, blocks (S j) i = (blocks j i + ten (i + j))%nat).
  { induction j; intros i; [cbn [blocks]; replace (i + 0)%nat with i by lia; lia|]. change (blocks (S (S j)) i) with (ten i + blocks (S j) (S i))%nat. rewrite IHj.
    change (blocks (S j) i) with (ten i + blocks j (S i))%nat. replace (S i + j)%nat with (i + S j)%nat by lia. lia. }
  induction m; intros i h H.
  - simpl. rewrite sum_const. assert (0 <= 10 ^ Z.of_nat i) by (apply Z.pow_nonneg; lia). assert (0 <= 800 * 10 ^ Z.of_nat i * K) by (apply Z.mul_nonneg_nonneg; lia). lia.
  - set (W := fun a => supported (P a) ms). set (X := 16 ^ Z.of_nat i). set (Y := 10 ^ Z.of_nat i).
    assert (HX : 0 <= X) by (apply Z.pow_nonneg; lia).
    assert (A : D * X * sum (fun x => one (game tell choose W (ten i) h x)) (all_draws n tell) <= 100 * Y * K).
    { unfold K, Y. rewrite <- ten_Z. eapply Z.le_trans; [apply (named_union (D * X) g P ms)|apply Z.eq_le_incl; ring]; auto; [apply Z.mul_nonneg_nonneg; lia|].
      intros a Ha k Hk. specialize (H O a ltac:(lia)). replace (i + 0)%nat with i in H by lia. apply H; [cbn [blocks]; lia|exact Hk]. }
    assert (B : 3 * (D * (16 * X)) * sum (fun x => one (game tell choose W (blocks m (S i)) (h + ten i) x)) (all_draws n tell) <= 800 * (10 * Y) * K).
    { replace (16 * X) with (16 ^ Z.of_nat (S i)) by (unfold X; rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; reflexivity).
      replace (10 * Y) with (10 ^ Z.of_nat (S i)) by (unfold Y; rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; reflexivity).
      apply IHm. intros j a Hj Ha k Hk. replace (S i + j)%nat with (i + S j)%nat by lia. apply H; [lia| |exact Hk]. cbn [blocks] in Ha |- *. lia. }
    assert (C : sum (fun x => one (game tell choose W (blocks (S m) i) h x)) (all_draws n tell) <=
                sum (fun x => one (game tell choose W (ten i) h x)) (all_draws n tell) + sum (fun x => one (game tell choose W (blocks m (S i)) (h + ten i) x)) (all_draws n tell)).
    { rewrite <- sum_add. apply sum_le. intros x _. change (blocks (S m) i) with (ten i + blocks m (S i))%nat. rewrite game_app. apply one_or. }
    set (a := sum (fun x => one (game tell choose W (ten i) h x)) (all_draws n tell)) in *. set (r := sum (fun x => one (game tell choose W (blocks m (S i)) (h + ten i) x)) (all_draws n tell)) in *.
    set (t := sum (fun x => one (game tell choose W (blocks (S m) i) h x)) (all_draws n tell)) in *.
    assert (T : 3 * (D * X) * t <= 3 * (D * X) * (a + r)) by (apply Z.mul_le_mono_nonneg_l; [assert (0 <= D * X) by (apply Z.mul_nonneg_nonneg; lia); lia|exact C]).
    replace (3 * (D * X) * (a + r)) with (3 * (D * X * a) + 3 * (D * X * r)) in T by ring.
    replace (3 * (D * (16 * X)) * r) with (48 * (D * X * r)) in B by ring. replace (800 * (10 * Y) * K) with (8000 * (Y * K)) in B by ring.
    replace (100 * Y * K) with (100 * (Y * K)) in A by ring. replace (800 * Y * K) with (800 * (Y * K)) by ring. lia.
Qed.


End Named.

(* What the program would ask: the places where all the others in the report received the same wording and the file says the other one. *)
Fixpoint unexplained (r : list (list bool)) (y : list (option bool)) : list (option bool) :=
  match y with
  | [] => []
  | v :: y => (match v with Some b => if same (map (hd false) r) (negb b) then Some b else None | None => None end) :: unexplained (map (@tl bool) r) y
  end.
Lemma unexplained_length : forall y r, length (unexplained r y) = length y.
Proof. induction y; intros r; simpl; [reflexivity|]. now rewrite IHy. Qed.

(* Every person outside the attacker's group, up to 100 of them, in every report the rule allows, for any number of files:
   alone_   the tests of one person alone,
   second   of one person beside one other,   at most 100 * 99,
   third    of one person beside two others,  at most 100 * 4,851.
   The numbers are the ones the program already uses for one person, two and three. *)
Theorem nobody_named (n : nat) (limit : Z) : (32 <= n)%nat -> nth_error limits1 (n - 32) = Some limit ->
  forall tell (A : Type) strat reply ends report alone_ second third looks,
  (forall t seen, length (strat t seen) = n) ->
  (forall h x y, report h x y = true ->
     supported (one_rule limit h) alone_ x y || supported (two_rule h) second x y || supported (three_rule h) third x y = true) ->
  (forall t, In t alone_ -> good n tell 1 t) -> size alone_ <= 100 ->
  (forall t, In t second -> good n tell 1 t) -> size second <= 9900 ->
  (forall t, In t third -> good n tell 1 t) -> size third <= 485100 ->
  1000 * sum (fun x => one (search tell A strat reply ends report looks 0 [] x)) (all_draws n tell) <= size (all_draws n tell).
Proof.
  intros small limit_is tell A strat reply ends report alone_ second third looks Hs Hr M1 S1 M2 S2 M3 S3. set (choose := chosen A strat reply).
  assert (Hc : forall t h, length (choose t h) = n) by (intros; apply Hs).
  set (W1 := fun i => supported (one_rule limit i) alone_). set (W2 := fun i => supported (two_rule i) second). set (W3 := fun i => supported (three_rule i) third).
  set (any := fun i x y => W1 i x y || W2 i x y || W3 i x y).
  set (G := fun W looks h => sum (fun x => one (game tell choose W looks h x)) (all_draws n tell)).
  assert (A1 : D1 * G W1 10%nat 0%nat <= Z.of_nat 10 * size alone_ * 2 ^ Z.of_nat 1 * size (all_draws n tell)).
  { apply (named_union n tell choose Hc D1 1 (one_rule limit) alone_); auto; [unfold D1; lia|]. intros i Hi. unfold one_rule. rewrite (early n small i Hi).
    apply (check_limits_ok D1 900 limits1); [unfold D1; lia|exact limits1_checked|assumption|assumption]. }
  assert (B1 : odds2 * G W2 10%nat 0%nat <= Z.of_nat 10 * size second * 2 ^ Z.of_nat 1 * size (all_draws n tell)).
  { apply (named_union n tell choose Hc odds2 1 two_rule second); auto; [unfold odds2; lia|]. intros i Hi k _. unfold two_rule. rewrite (early n small i Hi). apply group_rule_rare. unfold odds2. lia. }
  assert (C1 : odds3 * G W3 10%nat 0%nat <= Z.of_nat 10 * size third * 2 ^ Z.of_nat 1 * size (all_draws n tell)).
  { apply (named_union n tell choose Hc odds3 1 three_rule third); auto; [unfold odds3; lia|]. intros i Hi k _. unfold three_rule. rewrite (early n small i Hi). apply group_rule_rare. unfold odds3. lia. }
  assert (L : forall D P ts, 0 <= D -> (forall h, (h <? 10)%nat = false -> P h = group_rule (D * block h)) -> (forall t, In t ts -> good n tell 1 t) ->
              3 * D * G (fun i => supported (P i) ts) (blocks looks 0) 10%nat <= 800 * (size ts * 2 ^ Z.of_nat 1 * size (all_draws n tell))).
  { intros D P ts HD HP Ht. pose proof (named_blocks n tell choose Hc D 1 P ts HD ltac:(lia) Ht looks 0%nat 10%nat (later_strict n small looks D P HD HP)) as Q.
    change (Z.of_nat 0) with 0 in Q. rewrite !Z.pow_0_r, !Z.mul_1_r in Q. exact Q. }
  assert (A2 := L later1 (one_rule limit) alone_ ltac:(unfold later1; lia) ltac:(intros h E; unfold one_rule; now rewrite E) M1).
  assert (B2 := L later2 two_rule second ltac:(unfold later2; lia) ltac:(intros h E; unfold two_rule; now rewrite E) M2).
  assert (C2 := L later3 three_rule third ltac:(unfold later3; lia) ltac:(intros h E; unfold three_rule; now rewrite E) M3).
  fold W1 in A2. fold W2 in B2. fold W3 in C2.
  assert (T : forall l h, G any l h <= G W1 l h + G W2 l h + G W3 l h).
  { intros l h. unfold G. rewrite <- !sum_add. apply sum_le. intros x _. apply (game_split tell choose W1 W2 W3). }
  assert (U : sum (fun x => one (search tell A strat reply ends report looks 0 [] x)) (all_draws n tell) <= G any 10%nat 0%nat + G any (blocks looks 0) 10%nat).
  { unfold G. rewrite <- sum_add. apply sum_le. intros x _.
    eapply Z.le_trans; [apply (answers_do_not_help tell A strat reply ends report any x Hr looks 0)|]. fold choose.
    eapply Z.le_trans; [apply (game_more tell choose _ x looks (10 + blocks looks 0) 0); pose proof (blocks_far looks 0); lia|].
    rewrite game_app. change (0 + 10)%nat with 10%nat. apply one_or. }
  pose proof (T 10%nat 0%nat) as T1. pose proof (T (blocks looks 0) 10%nat) as T2.
  assert (P : 0 <= size (all_draws n tell)) by (apply sum_pos; intros; lia).
  set (O := size (all_draws n tell)) in *. change (Z.of_nat 10) with 10 in *. change (2 ^ Z.of_nat 1) with 2 in *.
  assert (E1 : size alone_ * 2 * O <= 200 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  assert (E2 : size second * 2 * O <= 19800 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  assert (E3 : size third * 2 * O <= 970200 * O) by (apply Z.mul_le_mono_nonneg_r; lia).
  replace (10 * size alone_ * 2 * O) with (10 * (size alone_ * 2 * O)) in A1 by ring.
  replace (10 * size second * 2 * O) with (10 * (size second * 2 * O)) in B1 by ring.
  replace (10 * size third * 2 * O) with (10 * (size third * 2 * O)) in C1 by ring.
  unfold D1, odds2, odds3 in A1, B1, C1. unfold later1, later2, later3 in A2, B2, C2.
  generalize dependent (G any 10%nat 0%nat). generalize dependent (G any (blocks looks 0) 10%nat). intros. lia.
Qed.
Print Assumptions nobody_named.
