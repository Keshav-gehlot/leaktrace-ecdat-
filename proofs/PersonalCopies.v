(* Personal copies (src/leaktrace/personal.py): the counting behind them, checked by the Coq proof checker.

   What is proven here, for every way the leakers or a dishonest server may act:
     nobody_innocent   how rarely somebody is named, alone or in a group, whose copy was not used
     one_of_two        two people who mix their copies: one of them is over the limit
     group_found       two or three people who mix their copies: the comparison of groups finds them
     change_costs      what each place costs that was swapped or left out on top of that
   Numbers.v puts in the numbers the program uses. docs/PERSONAL_COPIES_PROOF.md says in plain words what this means,
   what it assumes and what it does not cover. A checked proof is about the statements below, not about the program:
   tests/test_personal_proof.py compares the two. No cryptographer has reviewed it.

   How to read it: a probability is a count here. Every draw is equally likely, so "at most 1 in D" is written
   D * (number of draws where it happens) <= (number of all draws). *)
From Coq Require Import ZArith List Lia Bool.
Import ListNotations.
Open Scope Z_scope.
Arguments Z.mul : simpl never.
Arguments Z.add : simpl never.
Arguments Z.sub : simpl never.
Arguments Z.pow : simpl never.
Arguments Z.of_nat : simpl never.

(* --- sums over lists --- *)
Fixpoint sum {A} (f : A -> Z) (l : list A) : Z := match l with [] => 0 | a :: r => f a + sum f r end.
Definition one (b : bool) : Z := if b then 1 else 0.
Definition size {A} (l : list A) : Z := sum (fun _ => 1) l.

Lemma one_pos b : 0 <= one b. Proof. destruct b; simpl; lia. Qed.
Lemma one_or a b : one (a || b) <= one a + one b. Proof. destruct a, b; simpl; lia. Qed.

Lemma sum_app A (f : A -> Z) l m : sum f (l ++ m) = sum f l + sum f m.
Proof. induction l; simpl; lia. Qed.

Lemma sum_map A B (f : B -> Z) (g : A -> B) l : sum f (map g l) = sum (fun a => f (g a)) l.
Proof. induction l; simpl; lia. Qed.

Lemma sum_ext A (f g : A -> Z) l : (forall a, In a l -> f a = g a) -> sum f l = sum g l.
Proof. induction l; simpl; intros H; [lia|]. rewrite (H a) by auto. rewrite IHl by auto. lia. Qed.

Lemma sum_le A (f g : A -> Z) l : (forall a, In a l -> f a <= g a) -> sum f l <= sum g l.
Proof. induction l; simpl; intros H; [lia|]. pose proof (H a (or_introl eq_refl)). assert (sum f l <= sum g l) by auto. lia. Qed.

Lemma sum_add A (f g : A -> Z) l : sum (fun a => f a + g a) l = sum f l + sum g l.
Proof. induction l; simpl; lia. Qed.

Lemma sum_scale A c (f : A -> Z) l : sum (fun a => c * f a) l = c * sum f l.
Proof. induction l; cbn [sum]; [ring|]. rewrite IHl. ring. Qed.

Lemma sum_const A c (l : list A) : sum (fun _ => c) l = c * size l.
Proof. unfold size. induction l; cbn [sum]; [ring|]. rewrite IHl. ring. Qed.

Lemma sum_pos A (f : A -> Z) l : (forall a, In a l -> 0 <= f a) -> 0 <= sum f l.
Proof. intros H. replace 0 with (sum (fun _ : A => 0) l) by (rewrite sum_const; lia). apply sum_le; auto. Qed.

Lemma sum_member A (f : A -> Z) l a : (forall b, In b l -> 0 <= f b) -> In a l -> f a <= sum f l.
Proof.
  induction l as [|b l IH]; intros H; [intros []|]. simpl. intros [E|E]; simpl in H.
  - subst. assert (0 <= sum f l) by (apply sum_pos; auto). lia.
  - pose proof (H b (or_introl eq_refl)). assert (f a <= sum f l) by auto. lia.
Qed.

Lemma sum_swap A B (F : A -> B -> Z) l m : sum (fun a => sum (fun b => F a b) m) l = sum (fun b => sum (fun a => F a b) l) m.
Proof.
  induction l; simpl.
  - symmetry. rewrite sum_const. lia.
  - rewrite IHl, sum_add. reflexivity.
Qed.

Lemma sum_flat_map A B (f : B -> Z) (g : A -> list B) l : sum f (flat_map g l) = sum (fun a => sum f (g a)) l.
Proof. induction l; simpl; [lia|]. rewrite sum_app. lia. Qed.

(* --- all lists of k elements of l --- *)
Fixpoint pow {A} (l : list A) (k : nat) : list (list A) :=
  match k with O => [[]] | S k => flat_map (fun a => map (cons a) (pow l k)) l end.

Lemma sum_pow A (F : list A -> Z) l k : sum F (pow l (S k)) = sum (fun a => sum (fun r => F (a :: r)) (pow l k)) l.
Proof. simpl. rewrite sum_flat_map. apply sum_ext. intros. apply sum_map. Qed.

Lemma pow_length A (l : list A) k : forall x, In x (pow l k) -> length x = k.
Proof.
  induction k; simpl; intros x H.
  - destruct H as [H|[]]. now subst.
  - apply in_flat_map in H as (a & _ & H). apply in_map_iff in H as (r & E & H). subst. simpl. now rewrite (IHk r H).
Qed.

Lemma pow_each A (l : list A) k : forall x, In x (pow l k) -> forall w, In w x -> In w l.
Proof.
  induction k; simpl; intros x H w Hw.
  - destruct H as [H|[]]. subst. destruct Hw.
  - apply in_flat_map in H as (a & Ha & H). apply in_map_iff in H as (r & E & H). subst. destruct Hw as [E|Hw]; [now subst|eauto].
Qed.

Lemma pow_size A (l : list A) k : size (pow l k) = size l ^ Z.of_nat k.
Proof.
  induction k; [reflexivity|].
  unfold size at 1. rewrite sum_pow. rewrite (sum_ext _ _ (fun _ => size l ^ Z.of_nat k)) by (intros; exact IHk).
  rewrite sum_const, Nat2Z.inj_succ, Z.pow_succ_r by lia. lia.
Qed.

(* --- a draw is a word: one fair bit for each place --- *)
Definition bits := [false; true].
Definition words := pow bits.

Lemma words_size n : size (words n) = 2 ^ Z.of_nat n. Proof. unfold words. now rewrite pow_size. Qed.

Lemma sum_words F n : sum F (words (S n)) = sum (fun w => F (false :: w)) (words n) + sum (fun w => F (true :: w)) (words n).
Proof. unfold words. rewrite sum_pow. simpl. lia. Qed.

Lemma all_words : forall w, In w (words (length w)).
Proof.
  induction w as [|b w IH]; [now left|].
  unfold words. simpl. rewrite app_nil_r. apply in_or_app. destruct b; [right|left]; now apply in_map.
Qed.

Lemma pow2_pos n : 0 < 2 ^ Z.of_nat n. Proof. apply Z.pow_pos_nonneg; lia. Qed.

(* The draws of g people, place by place instead of person by person. *)
Fixpoint zipc (c : list bool) (t : list (list bool)) : list (list bool) :=
  match c, t with b :: c, w :: t => (b :: w) :: zipc c t | _, _ => [] end.

Lemma by_place n : forall g F, sum F (pow (words (S n)) g) = sum (fun c => sum (fun t => F (zipc c t)) (pow (words n) g)) (words g).
Proof.
  induction g; intros F; [simpl; lia|].
  rewrite sum_pow, sum_words, sum_words.
  rewrite (sum_ext _ _ (fun w => sum (fun c => sum (fun t => F ((false :: w) :: zipc c t)) (pow (words n) g)) (words g))) by (intros; apply IHg).
  rewrite (sum_ext _ (fun w => sum (fun r => F ((true :: w) :: r)) _) (fun w => sum (fun c => sum (fun t => F ((true :: w) :: zipc c t)) (pow (words n) g)) (words g))) by (intros; apply IHg).
  rewrite 2(sum_swap _ _ _ (words n)). f_equal; apply sum_ext; intros c _; now rewrite sum_pow.
Qed.

Lemma zipc_parts : forall c t, length c = length t -> map (hd false) (zipc c t) = c /\ map (@tl bool) (zipc c t) = t.
Proof.
  induction c; destruct t; simpl; intros H; try discriminate; [auto|].
  destruct (IHc t) as [E1 E2]; [lia|]. now rewrite E1, E2.
Qed.

(* --- comparing a found copy with what g people received --- *)
Definition same (c : list bool) (v : bool) : bool := forallb (Bool.eqb v) c.

(* At the places where all g received the same wording and the copy can be read:
   (how many places these are, how many agree with the copy minus how many do not). For one person that is every place. *)
Fixpoint stat (y : list (option bool)) (t : list (list bool)) : nat * Z :=
  match y with
  | [] => (O, 0)
  | o :: y => let c := map (hd false) t in let (k, e) := stat y (map (@tl bool) t) in
      match o with
      | None => (k, e)
      | Some v => if same c v then (S k, e + 1) else if same c (negb v) then (S k, e - 1) else (k, e)
      end
  end.

Lemma stat_zipc o y c t : length c = length t -> stat (o :: y) (zipc c t) =
  let (k, e) := stat y t in match o with None => (k, e)
    | Some v => if same c v then (S k, e + 1) else if same c (negb v) then (S k, e - 1) else (k, e) end.
Proof. intros H. simpl. destruct (zipc_parts c t H) as [E1 E2]. now rewrite E1, E2. Qed.

Lemma columns1 v a d : forall g, sum (fun c => if same c v then a else d) (words g) = a + (2 ^ Z.of_nat g - 1) * d.
Proof.
  induction g; [simpl; lia|]. rewrite sum_words, Nat2Z.inj_succ, Z.pow_succ_r by lia. simpl.
  destruct v; simpl; rewrite IHg, sum_const, words_size; ring.
Qed.

(* Of the 2^g ways g people can be given one place, one is "all the first wording" and one is "all the second". *)
Lemma columns v a b d g : (1 <= g)%nat ->
  sum (fun c => if same c v then a else if same c (negb v) then b else d) (words g) = a + b + (2 ^ Z.of_nat g - 2) * d.
Proof.
  destruct g; intros H; [lia|]. rewrite sum_words, Nat2Z.inj_succ, Z.pow_succ_r by lia. simpl.
  destruct v; simpl; [pose proof (columns1 false b d g) as E1; pose proof (columns1 true a d g) as E2
                     |pose proof (columns1 false a d g) as E1; pose proof (columns1 true b d g) as E2]; simpl in *; rewrite E1, E2; ring.
Qed.

Definition step (b : bool) : Z := if b then 1 else -1.
Definition walk (w : list bool) : Z := sum step w.

(* A test P that few random words of any length pass is passed by few draws, whatever the copy y says that they are compared with. *)
Lemma rare_from D P g : 0 <= D -> (1 <= g)%nat -> forall y j,
  (forall k, (k <= j + length y)%nat -> D * sum (fun w => one (P k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun t => sum (fun w => one (P (j + fst (stat y t))%nat (walk w + snd (stat y t)))) (words j)) (pow (words (length y)) g)
    <= 2 ^ Z.of_nat j * (2 ^ Z.of_nat g) ^ Z.of_nat (length y).
Proof.
  intros HD Hg. induction y as [|o y IH]; intros j H.
  - simpl stat. simpl length. cbn [fst snd]. rewrite sum_const, pow_size.
    replace (size (words 0)) with 1 by reflexivity. rewrite Z.pow_1_l by lia. change (Z.of_nat 0) with 0. rewrite Z.pow_0_r.
    specialize (H j ltac:(simpl; lia)).
    rewrite (sum_ext _ _ (fun w => one (P j (walk w)))); [lia|]. intros w _. now rewrite Nat.add_0_r, Z.add_0_r.
  - set (X := fun d i => sum (fun t => sum (fun w => one (P (j + (d + fst (stat y t)))%nat (walk w + (snd (stat y t) + i)))) (words j)) (pow (words (length y)) g)).
    assert (E : sum (fun t => sum (fun w => one (P (j + fst (stat (o :: y) t))%nat (walk w + snd (stat (o :: y) t)))) (words j)) (pow (words (length (o :: y))) g)
              = match o with None => 2 ^ Z.of_nat g * X O 0 | Some v => X 1%nat 1 + X 1%nat (-1) + (2 ^ Z.of_nat g - 2) * X O 0 end).
    { simpl length. rewrite by_place. destruct o as [v|].
      - rewrite <- (columns v _ _ _ g Hg). apply sum_ext. intros c Hc. unfold X.
        destruct (same c v) eqn:E1; [|destruct (same c (negb v)) eqn:E2];
          apply sum_ext; intros t Ht; apply pow_length in Hc, Ht; rewrite stat_zipc by congruence;
          destruct (stat y t) as [k e]; rewrite E1; try rewrite E2; cbn [fst snd]; apply sum_ext; intros w _; do 2 f_equal; lia.
      - rewrite (sum_ext _ _ (fun _ => X O 0)).
        + rewrite sum_const, words_size. lia.
        + intros c Hc. unfold X. apply sum_ext; intros t Ht; apply pow_length in Hc, Ht; rewrite stat_zipc by congruence;
          destruct (stat y t) as [k e]; cbn [fst snd]; apply sum_ext; intros w _; do 2 f_equal; lia. }
    rewrite E. clear E.
    assert (H0 : D * X O 0 <= 2 ^ Z.of_nat j * (2 ^ Z.of_nat g) ^ Z.of_nat (length y)).
    { replace (X O 0) with (sum (fun t => sum (fun w => one (P (j + fst (stat y t))%nat (walk w + snd (stat y t)))) (words j)) (pow (words (length y)) g)).
      - apply IH. intros k Hk. apply H. simpl. lia.
      - unfold X. apply sum_ext. intros t _. apply sum_ext. intros w _. do 2 f_equal; lia. }
    assert (H1 : D * (X 1%nat 1 + X 1%nat (-1)) <= 2 ^ Z.of_nat (S j) * (2 ^ Z.of_nat g) ^ Z.of_nat (length y)).
    { replace (X 1%nat 1 + X 1%nat (-1)) with (sum (fun t => sum (fun w => one (P (S j + fst (stat y t))%nat (walk w + snd (stat y t)))) (words (S j))) (pow (words (length y)) g)).
      - apply IH. intros k Hk. apply H. simpl. lia.
      - unfold X. rewrite <- sum_add. apply sum_ext. intros t _. rewrite sum_words.
        match goal with |- ?a + ?b = ?c + ?d => transitivity (d + c); [|apply Z.add_comm] end.
        f_equal; apply sum_ext; intros w _; do 2 f_equal; unfold walk; simpl; lia. }
    simpl length. rewrite Nat2Z.inj_succ, Z.pow_succ_r in * by lia.
    pose proof (pow2_pos g). pose proof (pow2_pos j).
    set (G := (2 ^ Z.of_nat g) ^ Z.of_nat (length y)) in *.
    assert (2 <= 2 ^ Z.of_nat g) by (destruct g; [lia|]; rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; pose proof (pow2_pos g); lia).
    destruct o; [|nia].
    assert ((2 ^ Z.of_nat g - 2) * (D * X O 0) <= (2 ^ Z.of_nat g - 2) * (2 ^ Z.of_nat j * G)) by (apply Z.mul_le_mono_nonneg_l; lia).
    lia.
Qed.

Theorem rare D P g y : 0 <= D -> (1 <= g)%nat ->
  (forall k, (k <= length y)%nat -> D * sum (fun w => one (P k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun t => one (let (k, e) := stat y t in P k e)) (pow (words (length y)) g) <= (2 ^ Z.of_nat g) ^ Z.of_nat (length y).
Proof.
  intros HD Hg H. pose proof (rare_from D P g HD Hg y O H) as R. change (2 ^ Z.of_nat 0) with 1 in R.
  rewrite (sum_ext _ _ (fun t => sum (fun w => one (P (0 + fst (stat y t))%nat (walk w + snd (stat y t)))) (words 0))); [lia|].
  intros t _. destruct (stat y t) as [k e]. simpl. change (walk []) with 0. rewrite Z.add_0_l. lia.
Qed.

(* --- many people, and somebody who chooses the copies --- *)
Fixpoint merge {A} (m : list bool) (t r : list A) : list A :=
  match m with
  | [] => []
  | true :: m => match t with a :: t => a :: merge m t r | [] => [] end
  | false :: m => match r with a :: r => a :: merge m t r | [] => [] end
  end.
Fixpoint select {A} (m : list bool) (l : list A) : list A :=
  match m, l with true :: m, a :: l => a :: select m l | false :: m, _ :: l => select m l | _, _ => [] end.
Definition members (m : list bool) : nat := length (select m m).
Definition others (m : list bool) : nat := members (map negb m).

Lemma members_cons b m : members (b :: m) = ((if b then 1 else 0) + members m)%nat.
Proof.
  unfold members. assert (E : forall A (m : list bool) (l l' : list A), length l = length l' -> length (select m l) = length (select m l')).
  { induction m0 as [|[] m0 IH]; destruct l, l'; simpl; intros; try discriminate; auto. }
  destruct b; simpl; reflexivity.
Qed.

Lemma merge_sum A (W : list A) : forall m F,
  sum F (pow W (length m)) = sum (fun r => sum (fun t => F (merge m t r)) (pow W (members m))) (pow W (others m)).
Proof.
  induction m as [|b m IH]; intros F; [simpl; lia|].
  unfold others in *. simpl map. rewrite !members_cons. simpl length. rewrite sum_pow. destruct b; simpl negb; cbv iota; simpl (1 + _)%nat; simpl (0 + _)%nat.
  - rewrite (sum_ext _ _ (fun a => sum (fun r => sum (fun t => F (a :: merge m t r)) (pow W (members m))) (pow W (members (map negb m))))) by (intros; apply IH).
    rewrite sum_swap. apply sum_ext. intros r _. now rewrite sum_pow.
  - rewrite sum_pow. apply sum_ext. intros a _. rewrite IH. reflexivity.
Qed.

Lemma select_merge A : forall m (t r : list A), length t = members m -> length r = others m -> select m (merge m t r) = t.
Proof.
  unfold others. induction m as [|b m IH]; intros t r Ht Hr; [destruct t; [reflexivity|discriminate]|].
  simpl map in Hr. rewrite members_cons in Ht, Hr. destruct b; simpl in *.
  - destruct t; [discriminate|]. simpl. f_equal. apply IH; auto.
  - destruct r; [discriminate|]. simpl. apply IH; auto.
Qed.

(* What each person's program tells the server before the copy is chosen: one yes or no, any function of their own draw. *)
Fixpoint tells (f : list (list bool -> bool)) (l : list (list bool)) : list bool :=
  match f, l with h :: f, a :: l => h a :: tells f l | _, _ => [] end.

Lemma tells_length : forall f l, length f = length l -> length (tells f l) = length l.
Proof. induction f; destruct l; simpl; intros; try discriminate; auto. Qed.

Lemma select_length A : forall m (l : list A), length l = length m -> length (select m l) = members m.
Proof. induction m as [|b m IH]; destruct l; simpl; intros H; try discriminate; [reflexivity|]. rewrite members_cons. destruct b; simpl; rewrite IH; auto. Qed.

Lemma tells_merge : forall m f t r, length f = length m -> length t = members m -> length r = others m ->
  tells f (merge m t r) = merge m (tells (select m f) t) (tells (select (map negb m) f) r).
Proof.
  unfold others. induction m as [|b m IH]; intros f t r Hf Ht Hr; [destruct f; [reflexivity|discriminate]|].
  destruct f as [|h f]; [discriminate|]. simpl map in *. rewrite members_cons in Ht, Hr. simpl in Hf. destruct b; simpl in *.
  - destruct t; [discriminate|]. simpl in *. f_equal. apply IH; lia.
  - destruct r; [discriminate|]. simpl in *. f_equal. apply IH; lia.
Qed.

Section Many.
Variable n : nat.                                       (* places *)
Variable tell : list (list bool -> bool).               (* one yes or no from every person *)
Definition all_draws : list (list (list bool)) := pow (words n) (length tell).

(* One group of people (the mask m), one test, one copy: the copy may depend on what everybody told. *)
Lemma one_group D P m (choose : list bool -> list (option bool)) :
  0 <= D -> length m = length tell -> (1 <= members m)%nat -> (forall h, length (choose h) = n) ->
  (forall k, (k <= n)%nat -> D * sum (fun w => one (P k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun x => one (let (k, e) := stat (choose (tells tell x)) (select m x) in P k e)) all_draws <= 2 ^ Z.of_nat (members m) * size all_draws.
Proof.
  intros HD Hm Hg Hc H. unfold all_draws. rewrite <- Hm, merge_sum, <- sum_scale.
  set (g := members m) in *. set (B := (2 ^ Z.of_nat g) ^ Z.of_nat n).
  assert (S0 : size (pow (words n) (length m)) = B * size (pow (words n) (others m))).
  { rewrite !pow_size, words_size. unfold B. rewrite <- !Z.pow_mul_r by lia. rewrite <- Z.pow_add_r by lia. f_equal.
    assert (length m = g + others m)%nat; [|nia].
    unfold g, others. clear. induction m as [|b m IH]; [reflexivity|]. simpl map. rewrite !members_cons. simpl length. destruct b; simpl; lia. }
  rewrite S0.
  replace (2 ^ Z.of_nat g * (B * size (pow (words n) (others m)))) with (sum (fun _ : list (list bool) => 2 ^ Z.of_nat g * B) (pow (words n) (others m)))
    by (rewrite sum_const; lia).
  apply sum_le. intros r Hr. apply pow_length in Hr.
  set (A := fun h => choose (merge m h (tells (select (map negb m) tell) r))).
  apply Z.le_trans with (D * sum (fun t => sum (fun h => one (let (k, e) := stat (A h) t in P k e)) (words g)) (pow (words n) g)).
  - apply Z.mul_le_mono_nonneg_l; [assumption|]. apply sum_le. intros t Ht. apply pow_length in Ht.
    rewrite select_merge, tells_merge by auto. fold (A (tells (select m tell) t)).
    apply (sum_member _ (fun h => one (let (k, e) := stat (A h) t in P k e))); [intros; apply one_pos|].
    replace g with (length (tells (select m tell) t)); [apply all_words|].
    rewrite tells_length; [assumption|]. rewrite Ht. apply select_length. now symmetry.
  - rewrite sum_swap, <- sum_scale.
    replace (2 ^ Z.of_nat g * B) with (sum (fun _ : list bool => B) (words g)) by (rewrite sum_const, words_size; lia).
    apply sum_le. intros h _. unfold B. rewrite <- (Hc (merge m h (tells (select (map negb m) tell) r))). fold (A h).
    apply rare; auto. unfold A. rewrite Hc. exact H.
Qed.

(* The whole comparison. The adversary holds every other copy, chooses file after file, and sees after each whether anything was
   reported about people whose copies it does not hold. "wrong" is a report about a group none of whose copies it holds: the game
   ends there. Until then the only answer it has had about them is "nothing", so the only thing it can use is how often (h). *)
Variable choose : list bool -> nat -> list (option bool).
Hypothesis choose_length : forall t h, length (choose t h) = n.

Definition reported (P : nat -> Z -> bool) (ms : list (list bool)) (x : list (list bool)) (y : list (option bool)) : bool :=
  existsb (fun m => let (k, e) := stat y (select m x) in P k e) ms.

(* The rule may be another one for each look: wrong h is the rule after h looks. *)
Fixpoint game (wrong : nat -> list (list bool) -> list (option bool) -> bool) (looks h : nat) (x : list (list bool)) : bool :=
  match looks with
  | O => false
  | S looks => if wrong h x (choose (tells tell x) h) then true else game wrong looks (S h) x
  end.

Lemma game_app wrong x : forall a b h, game wrong (a + b) h x = game wrong a h x || game wrong b (h + a) x.
Proof.
  induction a; intros b h; simpl; [now rewrite Nat.add_0_r|]. destruct (wrong h x _); [reflexivity|]. rewrite IHa. now rewrite Nat.add_succ_r.
Qed.

Lemma game_more wrong x a b h : (a <= b)%nat -> one (game wrong a h x) <= one (game wrong b h x).
Proof. intros L. replace b with (a + (b - a))%nat by lia. rewrite game_app. destruct (game wrong a h x); simpl; [lia|apply one_pos]. Qed.

(* As long as the rule stays the same: every look adds the same. *)
Lemma game_union D g P ms : 0 <= D -> (1 <= g)%nat -> (forall m, In m ms -> length m = length tell /\ members m = g) ->
  forall looks h, (forall i, (h <= i < h + looks)%nat -> forall k, (k <= n)%nat -> D * sum (fun w => one (P i k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  D * sum (fun x => one (game (fun i => reported (P i) ms) looks h x)) all_draws <= Z.of_nat looks * size ms * 2 ^ Z.of_nat g * size all_draws.
Proof.
  intros HD Hg Hm. induction looks; intros h H; [simpl; rewrite sum_const; lia|].
  assert (U : D * sum (fun x => one (reported (P h) ms x (choose (tells tell x) h))) all_draws <= size ms * 2 ^ Z.of_nat g * size all_draws).
  { specialize (H h ltac:(lia)). clear IHlooks. unfold reported. induction ms as [|m ms IH]; [simpl; rewrite sum_const; unfold size; simpl; lia|].
    destruct (Hm m (or_introl eq_refl)) as [L G].
    assert (O1 : D * sum (fun x => one (let (k, e) := stat (choose (tells tell x) h) (select m x) in P h k e)) all_draws <= 2 ^ Z.of_nat g * size all_draws).
    { rewrite <- G. apply (one_group D (P h) m (fun t => choose t h)); auto; lia. }
    assert (O2 := IH (fun m' Hm' => Hm m' (or_intror Hm'))).
    assert (sum (fun x => one (existsb (fun m => let (k, e) := stat (choose (tells tell x) h) (select m x) in P h k e) (m :: ms))) all_draws
            <= sum (fun x => one (let (k, e) := stat (choose (tells tell x) h) (select m x) in P h k e)
                             + one (existsb (fun m => let (k, e) := stat (choose (tells tell x) h) (select m x) in P h k e) ms)) all_draws).
    { apply sum_le. intros x _. apply one_or. }
    rewrite sum_add in H0. unfold size at 1. simpl. fold (size ms).
    apply Z.le_trans with (2 ^ Z.of_nat g * size all_draws + size ms * 2 ^ Z.of_nat g * size all_draws); [|apply Z.eq_le_incl; ring].
    eapply Z.le_trans; [apply Z.mul_le_mono_nonneg_l; [assumption|exact H0]|]. rewrite Z.mul_add_distr_l. lia. }
  assert (sum (fun x => one (game (fun i => reported (P i) ms) (S looks) h x)) all_draws
          <= sum (fun x => one (reported (P h) ms x (choose (tells tell x) h)) + one (game (fun i => reported (P i) ms) looks (S h) x)) all_draws).
  { apply sum_le. intros x _. simpl. destruct (reported (P h) ms x _); simpl; [pose proof (one_pos (game (fun i => reported (P i) ms) looks (S h) x)); lia|lia]. }
  rewrite sum_add in H0. specialize (IHlooks (S h) (fun i Hi => H i ltac:(lia))). rewrite Nat2Z.inj_succ. unfold Z.succ.
  apply Z.le_trans with (size ms * 2 ^ Z.of_nat g * size all_draws + Z.of_nat looks * size ms * 2 ^ Z.of_nat g * size all_draws); [|apply Z.eq_le_incl; ring].
  eapply Z.le_trans; [apply Z.mul_le_mono_nonneg_l; [assumption|exact H0]|]. rewrite Z.mul_add_distr_l. lia.
Qed.

(* --- a search without an end: after the first looks come blocks of 100, 1,000, 10,000, ... looks, and each block has a rule 16 times as strict
   as the block before. Ten times as many looks at a sixteenth of the error each: all blocks together stay below 8/3 of the first of them. --- *)
Definition ten (i : nat) : nat := (100 * 10 ^ i)%nat.
Arguments ten : simpl never.
Fixpoint blocks (m i : nat) : nat := match m with O => O | S m => (ten i + blocks m (S i))%nat end.

Lemma ten_Z i : Z.of_nat (ten i) = 100 * 10 ^ Z.of_nat i.
Proof. unfold ten. rewrite Nat2Z.inj_mul, Nat2Z.inj_pow. reflexivity. Qed.

Lemma blocks_far : forall m i, (m <= blocks m i)%nat.
Proof. induction m; intros i; simpl; [lia|]. specialize (IHm (S i)). assert (0 < 10 ^ i)%nat by (apply Nat.neq_0_lt_0, Nat.pow_nonzero; lia). unfold ten. lia. Qed.

Lemma game_blocks D g P ms : 0 <= D -> (1 <= g)%nat -> (forall m, In m ms -> length m = length tell /\ members m = g) ->
  forall m i h, (forall j a, (j < m)%nat -> (h + blocks j i <= a < h + blocks (S j) i)%nat -> forall k, (k <= n)%nat ->
                  D * 16 ^ Z.of_nat (i + j) * sum (fun w => one (P a k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  3 * (D * 16 ^ Z.of_nat i) * sum (fun x => one (game (fun a => reported (P a) ms) (blocks m i) h x)) all_draws
    <= 800 * 10 ^ Z.of_nat i * (size ms * 2 ^ Z.of_nat g * size all_draws).
Proof.
  intros HD Hg Hm. set (K := size ms * 2 ^ Z.of_nat g * size all_draws).
  assert (HK : 0 <= K).
  { unfold K. repeat apply Z.mul_nonneg_nonneg; try (apply sum_pos; intros; lia). apply Z.pow_nonneg. lia. }
  assert (blocks_end : forall j i, blocks (S j) i = (blocks j i + ten (i + j))%nat).
  { induction j; intros i; [cbn [blocks]; replace (i + 0)%nat with i by lia; lia|]. change (blocks (S (S j)) i) with (ten i + blocks (S j) (S i))%nat. rewrite IHj.
    change (blocks (S j) i) with (ten i + blocks j (S i))%nat. replace (S i + j)%nat with (i + S j)%nat by lia. lia. }
  induction m; intros i h H.
  - simpl. rewrite sum_const. assert (0 <= 10 ^ Z.of_nat i) by (apply Z.pow_nonneg; lia). assert (0 <= 800 * 10 ^ Z.of_nat i * K) by (apply Z.mul_nonneg_nonneg; lia). lia.
  - set (W := fun a => reported (P a) ms). set (X := 16 ^ Z.of_nat i). set (Y := 10 ^ Z.of_nat i).
    assert (HX : 0 <= X) by (apply Z.pow_nonneg; lia).
    assert (A : D * X * sum (fun x => one (game W (ten i) h x)) all_draws <= 100 * Y * K).
    { unfold K, Y. rewrite <- ten_Z. eapply Z.le_trans; [apply (game_union (D * X) g P ms)|apply Z.eq_le_incl; ring]; auto; [apply Z.mul_nonneg_nonneg; lia|].
      intros a Ha k Hk. specialize (H O a ltac:(lia)). replace (i + 0)%nat with i in H by lia. apply H; [cbn [blocks]; lia|exact Hk]. }
    assert (B : 3 * (D * (16 * X)) * sum (fun x => one (game W (blocks m (S i)) (h + ten i) x)) all_draws <= 800 * (10 * Y) * K).
    { replace (16 * X) with (16 ^ Z.of_nat (S i)) by (unfold X; rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; reflexivity).
      replace (10 * Y) with (10 ^ Z.of_nat (S i)) by (unfold Y; rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia; reflexivity).
      apply IHm. intros j a Hj Ha k Hk. replace (S i + j)%nat with (i + S j)%nat by lia. apply H; [lia| |exact Hk]. cbn [blocks] in Ha |- *. lia. }
    assert (C : sum (fun x => one (game W (blocks (S m) i) h x)) all_draws <=
                sum (fun x => one (game W (ten i) h x)) all_draws + sum (fun x => one (game W (blocks m (S i)) (h + ten i) x)) all_draws).
    { rewrite <- sum_add. apply sum_le. intros x _. change (blocks (S m) i) with (ten i + blocks m (S i))%nat. rewrite game_app. apply one_or. }
    set (a := sum (fun x => one (game W (ten i) h x)) all_draws) in *. set (r := sum (fun x => one (game W (blocks m (S i)) (h + ten i) x)) all_draws) in *.
    set (t := sum (fun x => one (game W (blocks (S m) i) h x)) all_draws) in *.
    assert (T : 3 * (D * X) * t <= 3 * (D * X) * (a + r)) by (apply Z.mul_le_mono_nonneg_l; [assert (0 <= D * X) by (apply Z.mul_nonneg_nonneg; lia); lia|exact C]).
    replace (3 * (D * X) * (a + r)) with (3 * (D * X * a) + 3 * (D * X * r)) in T by ring.
    replace (3 * (D * (16 * X)) * r) with (48 * (D * X * r)) in B by ring. replace (800 * (10 * Y) * K) with (8000 * (Y * K)) in B by ring.
    replace (100 * Y * K) with (100 * (Y * K)) in A by ring. replace (800 * Y * K) with (800 * (Y * K)) by ring. lia.
Qed.

(* People alone, pairs and threes together: the game ends wrongly only if one of the three kinds of report ends it. *)
Lemma game_split w1 w2 w3 x : forall looks h,
  one (game (fun i x y => w1 i x y || w2 i x y || w3 i x y) looks h x) <= one (game w1 looks h x) + one (game w2 looks h x) + one (game w3 looks h x).
Proof.
  induction looks; intros h; [simpl; lia|]. simpl. specialize (IHlooks (S h)).
  pose proof (one_pos (game w1 looks (S h) x)). pose proof (one_pos (game w2 looks (S h) x)). pose proof (one_pos (game w3 looks (S h) x)).
  destruct (w1 h x _), (w2 h x _), (w3 h x _); simpl in *; lia.
Qed.

(* The first looks, h, h + 1, ..., under rules that each let one group in D pass. *)
Theorem nobody_innocent looks h D1 D2 D3 P1 P2 P3 ones_ pairs threes :
  0 <= D1 -> 0 <= D2 -> 0 <= D3 ->
  (forall m, In m ones_ -> length m = length tell /\ members m = 1%nat) ->
  (forall m, In m pairs -> length m = length tell /\ members m = 2%nat) ->
  (forall m, In m threes -> length m = length tell /\ members m = 3%nat) ->
  (forall i, (h <= i < h + looks)%nat -> forall k, (k <= n)%nat -> D1 * sum (fun w => one (P1 i k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  (forall i, (h <= i < h + looks)%nat -> forall k, (k <= n)%nat -> D2 * sum (fun w => one (P2 i k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  (forall i, (h <= i < h + looks)%nat -> forall k, (k <= n)%nat -> D3 * sum (fun w => one (P3 i k (walk w))) (words k) <= 2 ^ Z.of_nat k) ->
  exists a b c,
    D1 * a <= Z.of_nat looks * size ones_ * 2 * size all_draws /\ D2 * b <= Z.of_nat looks * size pairs * 4 * size all_draws /\
    D3 * c <= Z.of_nat looks * size threes * 8 * size all_draws /\
    sum (fun x => one (game (fun i x y => reported (P1 i) ones_ x y || reported (P2 i) pairs x y || reported (P3 i) threes x y) looks h x)) all_draws <= a + b + c.
Proof.
  intros HD1 HD2 HD3 M1 M2 M3 H1 H2 H3.
  exists (sum (fun x => one (game (fun i => reported (P1 i) ones_) looks h x)) all_draws), (sum (fun x => one (game (fun i => reported (P2 i) pairs) looks h x)) all_draws),
         (sum (fun x => one (game (fun i => reported (P3 i) threes) looks h x)) all_draws).
  split; [apply (game_union D1 1); auto; lia|]. split; [apply (game_union D2 2); auto; lia|]. split; [apply (game_union D3 3); auto; lia|].
  rewrite <- !sum_add. apply sum_le. intros x _. apply (game_split (fun i => reported (P1 i) ones_) (fun i => reported (P2 i) pairs) (fun i => reported (P3 i) threes)).
Qed.

(* All looks after the first h, however many: m blocks. *)
Definition strict (h m : nat) (D : Z) (P : nat -> nat -> Z -> bool) : Prop :=
  forall j a, (j < m)%nat -> (h + blocks j 0 <= a < h + blocks (S j) 0)%nat -> forall k, (k <= n)%nat -> D * 16 ^ Z.of_nat j * sum (fun w => one (P a k (walk w))) (words k) <= 2 ^ Z.of_nat k.

Theorem nobody_later h m D1 D2 D3 P1 P2 P3 ones_ pairs threes :
  0 <= D1 -> 0 <= D2 -> 0 <= D3 ->
  (forall m, In m ones_ -> length m = length tell /\ members m = 1%nat) ->
  (forall m, In m pairs -> length m = length tell /\ members m = 2%nat) ->
  (forall m, In m threes -> length m = length tell /\ members m = 3%nat) ->
  strict h m D1 P1 -> strict h m D2 P2 -> strict h m D3 P3 ->
  exists a b c,
    3 * D1 * a <= 800 * (size ones_ * 2 * size all_draws) /\ 3 * D2 * b <= 800 * (size pairs * 4 * size all_draws) /\
    3 * D3 * c <= 800 * (size threes * 8 * size all_draws) /\
    sum (fun x => one (game (fun i x y => reported (P1 i) ones_ x y || reported (P2 i) pairs x y || reported (P3 i) threes x y) (blocks m 0) h x)) all_draws <= a + b + c.
Proof.
  intros HD1 HD2 HD3 M1 M2 M3 H1 H2 H3.
  assert (B : forall D g P ms, 0 <= D -> (1 <= g)%nat -> (forall m, In m ms -> length m = length tell /\ members m = g) -> strict h m D P ->
              3 * D * sum (fun x => one (game (fun a => reported (P a) ms) (blocks m 0) h x)) all_draws <= 800 * (size ms * 2 ^ Z.of_nat g * size all_draws)).
  { intros D g P ms HD Hg Hm H. pose proof (game_blocks D g P ms HD Hg Hm m 0 h H) as G. change (Z.of_nat 0) with 0 in G. rewrite !Z.pow_0_r, !Z.mul_1_r in G. exact G. }
  exists (sum (fun x => one (game (fun i => reported (P1 i) ones_) (blocks m 0) h x)) all_draws), (sum (fun x => one (game (fun i => reported (P2 i) pairs) (blocks m 0) h x)) all_draws),
         (sum (fun x => one (game (fun i => reported (P3 i) threes) (blocks m 0) h x)) all_draws).
  split; [apply (B D1 1%nat); auto|]. split; [apply (B D2 2%nat); auto|]. split; [apply (B D3 3%nat); auto|].
  rewrite <- !sum_add. apply sum_le. intros x _. apply (game_split (fun i => reported (P1 i) ones_) (fun i => reported (P2 i) pairs) (fun i => reported (P3 i) threes)).
Qed.
End Many.

(* Which block a look belongs to: a looks came after the first ones. The program counts the same way. *)
Fixpoint stage (fuel a i : nat) : nat := match fuel with O => i | S f => if (a <? ten i)%nat then i else stage f (a - ten i) (S i) end.

Lemma stage_ok : forall j fuel a i, (j < fuel)%nat -> (blocks j i <= a < blocks (S j) i)%nat -> stage fuel a i = (i + j)%nat.
Proof.
  induction j; intros fuel a i F H; (destruct fuel as [|fuel]; [lia|]).
  - cbn [blocks] in H. cbn [stage]. replace (a <? ten i)%nat with true by (symmetry; apply Nat.ltb_lt; lia). lia.
  - change (blocks (S j) i) with (ten i + blocks j (S i))%nat in H. change (blocks (S (S j)) i) with (ten i + blocks (S j) (S i))%nat in H.
    cbn [stage]. replace (a <? ten i)%nat with false by (symmetry; apply Nat.ltb_ge; lia). rewrite IHj; lia.
Qed.

(* --- everything the attacker sees ---
   strat: how the attacker makes the next file from the yes or no of every person's program and from ALL answers so far.
   reply: what is said about a file when no innocent person is reported. It names the attacker's own people if their copies fit. Their draws are fixed and
          known to the attacker, so it is any function of the look and the file.
   ends:  after a report of a group that holds one of the attacker's people AND innocent ones, no draw that exists is compared again. It may depend on every draw.
   wrong': the report really made; it may leave out some of those that the rule would allow (no groups are tried when somebody fits alone). *)
Section Answers.
Variables (tell : list (list bool -> bool)) (A : Type) (strat : list bool -> list A -> list (option bool)) (reply : nat -> list (option bool) -> A).
Variable ends : nat -> list (list bool) -> list (option bool) -> bool.

Fixpoint search (wrong : nat -> list (list bool) -> list (option bool) -> bool) (looks h : nat) (seen : list A) (x : list (list bool)) : bool :=
  match looks with
  | O => false
  | S looks => let y := strat (tells tell x) seen in if wrong h x y then true else if ends h x y then false else search wrong looks (S h) (seen ++ [reply h y]) x
  end.

Fixpoint answers (t : list bool) (h : nat) : list A := match h with O => [] | S h => answers t h ++ [reply h (strat t (answers t h))] end.
Definition chosen (t : list bool) (h : nat) : list (option bool) := strat t (answers t h).

(* So all answers together help the attacker no more than knowing how often it tried. *)
Theorem answers_do_not_help wrong' wrong x : (forall h x y, wrong' h x y = true -> wrong h x y = true) ->
  forall looks h, one (search wrong' looks h (answers (tells tell x) h) x) <= one (game tell chosen wrong looks h x).
Proof.
  intros W. induction looks; intros h; [simpl; lia|]. cbn [search game]. fold (chosen (tells tell x) h).
  destruct (wrong h x (chosen (tells tell x) h)) eqn:E; [destruct (wrong' h x (chosen (tells tell x) h)), (ends h x (chosen (tells tell x) h)); simpl; try lia; destruct (search _ _ _ _ _); simpl; lia|].
  destruct (wrong' h x (chosen (tells tell x) h)) eqn:E'; [apply W in E'; congruence|].
  destruct (ends h x (chosen (tells tell x) h)); [simpl; apply one_pos|]. apply (IHlooks (S h)).
Qed.
End Answers.


(* --- the two tests the program uses --- *)
Definition down (w : list bool) : Z := sum (fun b => one (negb b)) w.
(* How many words of k bits have at most s zeros: the binomial coefficients C(k,0) + ... + C(k,s). *)
Definition upto (k : nat) (s : Z) : Z := sum (fun w => one (down w <=? s)) (words k).

Lemma walk_down : forall w, walk w = Z.of_nat (length w) - 2 * down w.
Proof. unfold walk, down. induction w as [|[] w IH]; simpl sum; simpl length; rewrite ?Nat2Z.inj_succ; unfold step in *; simpl in *; lia. Qed.

Lemma down_range : forall w, 0 <= down w <= Z.of_nat (length w).
Proof. unfold down. induction w as [|[] w IH]; simpl sum; simpl length; rewrite ?Nat2Z.inj_succ; simpl in *; lia. Qed.

(* Groups: s of the k places do not agree with the copy. The group is reported if odds * upto k s <= 2^k. *)
Definition group_rule (odds : Z) (k : nat) (e : Z) : bool := odds * upto k ((Z.of_nat k - e) / 2) <=? 2 ^ Z.of_nat k.

Theorem group_rule_rare odds k : 0 <= odds -> odds * sum (fun w => one (group_rule odds k (walk w))) (words k) <= 2 ^ Z.of_nat k.
Proof.
  intros HO.
  assert (E : sum (fun w => one (group_rule odds k (walk w))) (words k) = sum (fun w => one (group_rule odds k (Z.of_nat k - 2 * down w) && (down w <=? Z.of_nat k))) (words k)).
  { apply sum_ext. intros w Hw. apply pow_length in Hw. rewrite walk_down, Hw. pose proof (down_range w). rewrite Hw in H.
    replace (down w <=? Z.of_nat k) with true by (symmetry; apply Z.leb_le; lia). now rewrite andb_true_r. }
  assert (G : forall s, odds * sum (fun w => one (group_rule odds k (Z.of_nat k - 2 * down w) && (down w <=? Z.of_nat s))) (words k) <= 2 ^ Z.of_nat k);
    [|rewrite E; apply G].
  clear E. induction s as [|s IH].
  - destruct (group_rule odds k (Z.of_nat k)) eqn:R.
    + unfold group_rule in R. apply Z.leb_le in R. replace ((Z.of_nat k - Z.of_nat k) / 2) with 0 in R by (rewrite Z.sub_diag; reflexivity).
      apply Z.le_trans with (odds * upto k 0); [|assumption]. apply Z.mul_le_mono_nonneg_l; [assumption|]. unfold upto. apply sum_le. intros w _.
      change (Z.of_nat 0) with 0. destruct (down w <=? 0); [destruct (group_rule _ _ _); simpl; lia|rewrite andb_false_r; simpl; lia].
    + rewrite (sum_ext _ _ (fun _ => 0)); [rewrite sum_const; pose proof (pow2_pos k); lia|]. intros w _. pose proof (down_range w).
      change (Z.of_nat 0) with 0. destruct (down w <=? 0) eqn:L; [|now rewrite andb_false_r]. apply Z.leb_le in L.
      replace (Z.of_nat k - 2 * down w) with (Z.of_nat k) by lia. now rewrite R.
  - set (z := Z.of_nat (S s)) in *. destruct (group_rule odds k (Z.of_nat k - 2 * z)) eqn:R.
    + unfold group_rule in R. apply Z.leb_le in R. replace ((Z.of_nat k - (Z.of_nat k - 2 * z)) / 2) with z in R by (replace (Z.of_nat k - (Z.of_nat k - 2 * z)) with (z * 2) by ring; symmetry; apply Z.div_mul; lia).
      apply Z.le_trans with (odds * upto k z); [|assumption]. apply Z.mul_le_mono_nonneg_l; [assumption|]. unfold upto. apply sum_le. intros w _.
      destruct (down w <=? z); [destruct (group_rule _ _ _); simpl; lia|rewrite andb_false_r; simpl; lia].
    + rewrite (sum_ext _ _ (fun w => one (group_rule odds k (Z.of_nat k - 2 * down w) && (down w <=? Z.of_nat s)))); [assumption|]. intros w _.
      destruct (down w <=? Z.of_nat s) eqn:L1; destruct (down w <=? z) eqn:L2; try reflexivity.
      * apply Z.leb_le in L1. apply Z.leb_gt in L2. lia.
      * apply Z.leb_gt in L1. apply Z.leb_le in L2. replace (down w) with z by lia. now rewrite R.
Qed.

(* One person: reported if (places that agree) - (places that do not) > z. *)
Definition above (k : nat) (z : Z) : Z := sum (fun w => one (z <? walk w)) (words k).
Definition at_ (k : nat) (z : Z) : Z := sum (fun w => one (walk w =? z)) (words k).

Lemma above_step k z : above (S k) z = above k (z + 1) + above k (z - 1).
Proof.
  unfold above. rewrite sum_words. f_equal; apply sum_ext; intros w _; unfold walk; simpl; f_equal;
  [destruct (z <? -1 + sum step w) eqn:A, (z + 1 <? sum step w) eqn:B|destruct (z <? 1 + sum step w) eqn:A, (z - 1 <? sum step w) eqn:B]; try reflexivity;
  rewrite ?Z.ltb_lt, ?Z.ltb_ge in *; lia.
Qed.

Lemma at_step k z : at_ (S k) z = at_ k (z + 1) + at_ k (z - 1).
Proof.
  unfold at_. rewrite sum_words. f_equal; apply sum_ext; intros w _; unfold walk; simpl; f_equal;
  [destruct (-1 + sum step w =? z) eqn:A, (sum step w =? z + 1) eqn:B|destruct (1 + sum step w =? z) eqn:A, (sum step w =? z - 1) eqn:B]; try reflexivity;
  rewrite ?Z.eqb_eq, ?Z.eqb_neq in *; lia.
Qed.

Lemma at_none z : at_ 0 z = one (0 =? z).
Proof. unfold at_. change (words 0) with [@nil bool]. cbn [sum]. change (walk []) with 0. lia. Qed.

Lemma at_mirror : forall k z, at_ k (- z) = at_ k z.
Proof.
  induction k; intros z.
  - rewrite !at_none. destruct z; reflexivity.
  - rewrite !at_step. replace (- z + 1) with (- (z - 1)) by lia. replace (- z - 1) with (- (z + 1)) by lia. rewrite !IHk. lia.
Qed.

Lemma at_falls : forall k z, -1 <= z -> at_ k (z + 2) <= at_ k z.
Proof.
  induction k; intros z Hz.
  - rewrite !at_none. destruct (0 =? z + 2) eqn:A; [apply Z.eqb_eq in A; lia|]. apply one_pos.
  - rewrite !at_step. replace (z + 2 + 1) with (z + 1 + 2) by lia. replace (z + 2 - 1) with (z + 1) by lia.
    assert (at_ k (z + 1 + 2) <= at_ k (z - 1)); [|lia].
    destruct (Z.eq_dec z (-1)) as [->|N].
    + replace (-1 + 1 + 2) with 2 by lia. replace (-1 - 1) with (- 2) by lia. change (-2) with (Z.opp 2). rewrite at_mirror. apply Z.le_refl.
    + pose proof (IHk (z + 1) ltac:(lia)). pose proof (IHk (z - 1) ltac:(lia)). replace (z - 1 + 2) with (z + 1) in H0 by lia. lia.
Qed.

Lemma above_at k z : above k (z - 1) = above k z + at_ k z.
Proof.
  unfold above, at_. rewrite <- sum_add. apply sum_ext. intros w _.
  destruct (z - 1 <? walk w) eqn:A, (z <? walk w) eqn:B, (walk w =? z) eqn:C; simpl; try reflexivity;
  rewrite ?Z.ltb_lt, ?Z.ltb_ge, ?Z.eqb_eq, ?Z.eqb_neq in *; lia.
Qed.

(* Two readable places fewer never make a wrong report more likely. *)
Lemma fewer_places k z : 0 <= z -> 4 * above k z <= above (S (S k)) z.
Proof.
  intros Hz. rewrite !above_step. replace (z + 1 - 1) with z by lia. replace (z - 1 + 1) with z by lia.
  pose proof (above_at k z). pose proof (above_at k (z - 1)). pose proof (above_at k (z + 1)). pose proof (above_at k (z + 1 + 1)).
  replace (z + 1 - 1) with z in * by lia. replace (z + 1 + 1 - 1) with (z + 1) in * by lia.
  pose proof (at_falls k z ltac:(lia)). pose proof (at_falls k (z - 1) ltac:(lia)).
  replace (z + 2) with (z + 1 + 1) in * by lia. replace (z - 1 + 2) with (z + 1) in * by lia. lia.
Qed.

Theorem limit_rare D n z : 0 <= D -> 0 <= z -> D * above n z <= 2 ^ Z.of_nat n -> D * above (n - 1) z <= 2 ^ Z.of_nat (n - 1) ->
  forall k, (k <= n)%nat -> D * sum (fun w => one (z <? walk w)) (words k) <= 2 ^ Z.of_nat k.
Proof.
  intros HD Hz H1 H2 k Hk. change (D * above k z <= 2 ^ Z.of_nat k).
  assert (St : forall i, D * above (k + 2 * i) z <= 2 ^ Z.of_nat (k + 2 * i) -> D * above k z <= 2 ^ Z.of_nat k).
  { induction i; intros H; [now rewrite Nat.add_0_r in H|]. apply IHi.
    replace (k + 2 * S i)%nat with (S (S (k + 2 * i))) in H by lia. rewrite !Nat2Z.inj_succ, !Z.pow_succ_r in H by lia.
    pose proof (fewer_places (k + 2 * i) z Hz). nia. }
  destruct (Nat.Even_or_Odd (n - k)) as [[i E]|[i E]].
  - apply (St i). now replace (k + 2 * i)%nat with n by lia.
  - apply (St i). now replace (k + 2 * i)%nat with (n - 1)%nat by lia.
Qed.

(* --- finding those who mixed their copies --- *)
Definition score (y : list (option bool)) (x : list bool) : Z := snd (stat y [x]).

(* Whatever the copy says: where two people received different wordings, one gains what the other loses. *)
Theorem two_scores : forall y a b, score y a + score y b = 2 * snd (stat y [a; b]).
Proof.
  unfold score. induction y as [|o y IH]; intros a b; [reflexivity|]. simpl. specialize (IH (tl a) (tl b)).
  destruct (stat y [tl a]) as [k1 e1], (stat y [tl b]) as [k2 e2], (stat y [tl a; tl b]) as [k3 e3]. simpl in IH.
  unfold same. destruct o as [v|]; [|simpl; lia]. destruct v, (hd false a), (hd false b); simpl; lia.
Qed.

Fixpoint alike (n : nat) (t : list (list bool)) : Z :=
  match n with O => 0 | S n => let c := map (hd false) t in one (same c true || same c false) + alike n (map (@tl bool) t) end.

(* A copy made from the copies of the group: nothing is missing, and where all received the same it says that. *)
Fixpoint made (y : list (option bool)) (t : list (list bool)) : Prop :=
  match y with
  | [] => True
  | None :: _ => False
  | Some v :: y => same (map (hd false) t) (negb v) = false /\ made y (map (@tl bool) t)
  end.

Lemma made_stat : forall y t, made y t -> stat y t = (Z.to_nat (alike (length y) t), alike (length y) t) /\ 0 <= alike (length y) t.
Proof.
  induction y as [|o y IH]; intros t H; [simpl; split; [reflexivity|lia]|]. destruct o as [v|]; [|destruct H]. destruct H as [H1 H2].
  destruct (IH _ H2) as [E P]. simpl stat. simpl alike. rewrite E, H1.
  replace (same (map (hd false) t) true || same (map (hd false) t) false) with (same (map (hd false) t) v)
    by (destruct v; simpl in H1; rewrite H1; [now rewrite orb_false_r|reflexivity]).
  destruct (same (map (hd false) t) v); simpl one; split; try lia; f_equal; lia.
Qed.

(* What the leakers change on top costs at most 2 for each place where they put in what none of them received, and 1 for each left out. *)
Fixpoint changed (y z : list (option bool)) : Z :=
  match y, z with
  | a :: y, b :: z => (match a, b with Some u, Some v => if Bool.eqb u v then 0 else 2 | None, None => 0 | _, _ => 1 end) + changed y z
  | _, _ => 0
  end.

Theorem change_costs : forall y z t, length y = length z -> snd (stat z t) - changed y z <= snd (stat y t).
Proof.
  induction y as [|a y IH]; destruct z as [|b z]; intros t H; try discriminate H; [simpl; lia|].
  simpl. specialize (IH z (map (@tl bool) t) ltac:(simpl in H; lia)).
  destruct (stat y _) as [k1 e1], (stat z _) as [k2 e2]. simpl in IH.
  destruct a as [[]|], b as [[]|]; simpl; destruct (same (map (hd false) t) true), (same (map (hd false) t) false); simpl; lia.
Qed.

Theorem one_of_two y z a b limit : length y = length z -> made z [a; b] -> limit < alike (length z) [a; b] - changed y z ->
  limit < score y a \/ limit < score y b.
Proof.
  intros L M H. pose proof (two_scores y a b). pose proof (change_costs y z [a; b] L). destruct (made_stat z [a; b] M) as [E _].
  rewrite E in H1. simpl in H1. lia.
Qed.

Theorem group_found odds y t : made y t -> odds <= 2 ^ alike (length y) t -> (let (k, e) := stat y t in group_rule odds k e) = true.
Proof.
  intros M H. destruct (made_stat y t M) as [E P]. rewrite E. unfold group_rule. rewrite Z2Nat.id by assumption. rewrite Z.sub_diag. change (0 / 2) with 0.
  apply Z.leb_le. assert (U : upto (Z.to_nat (alike (length y) t)) 0 = 1); [|rewrite U; lia].
  generalize (Z.to_nat (alike (length y) t)). clear. induction n; [reflexivity|].
  unfold upto in *. rewrite sum_words.
  rewrite (sum_ext _ (fun w => one (down (false :: w) <=? 0)) (fun _ => 0)).
  - rewrite sum_const, <- IHn. simpl. apply sum_ext. intros w _. reflexivity.
  - intros w _. pose proof (down_range w). unfold down in *. simpl. destruct (1 + _ <=? 0) eqn:A; [apply Z.leb_le in A; lia|reflexivity].
Qed.

(* How often g people receive the same wording at only a few places. *)
Definition few (g n : nat) (a : Z) : Z := sum (fun t => one (alike n t <=? a)) (pow (words n) g).

Lemma few_step g n a : (1 <= g)%nat -> few g (S n) a = 2 * few g n (a - 1) + (2 ^ Z.of_nat g - 2) * few g n a.
Proof.
  intros Hg. unfold few. rewrite by_place.
  replace (2 * sum (fun t => one (alike n t <=? a - 1)) (pow (words n) g)) with
    (sum (fun t => one (alike n t <=? a - 1)) (pow (words n) g) + sum (fun t => one (alike n t <=? a - 1)) (pow (words n) g)) by lia.
  rewrite <- (columns true _ _ _ g Hg). apply sum_ext. intros c Hc.
  destruct (same c true) eqn:E1; [|simpl negb; destruct (same c false) eqn:E2]; apply sum_ext; intros t Ht; apply pow_length in Hc, Ht;
    simpl alike; destruct (zipc_parts c t ltac:(congruence)) as [P1 P2]; rewrite P1, P2, E1; try rewrite E2; simpl one; f_equal;
    match goal with |- (?p <=? ?q) = (?r <=? ?s) => destruct (p <=? q) eqn:A, (r <=? s) eqn:B; try reflexivity; rewrite ?Z.leb_le, ?Z.leb_gt in *; lia end.
Qed.
