import Std

/- Accounting model for one active history between deposits.
   All numbers are abstract. Ownership, membership, transaction binding, the
   funding roster and confirmation are inputs from outside this model. -/
namespace Settlement

inductive Mode where
  | stock
  | pool

structure Book where
  backing : Nat    -- allocated principal, excluding a stock round's fee budget
  live : Nat       -- total value of spendable internal notes
  due : Nat        -- withdrawals requested but still inside the principal
  paid : Nat       -- cumulative confirmed withdrawals on this history
  fees : Nat       -- fees taken from principal by the pool
  used : List Nat  -- public spend markers

structure Move where
  markers : List Nat
  consumed : Nat
  created : Nat
  withdrawal : Nat
  fee : Nat

structure Valid (s : Book) (m : Move) : Prop where
  present : m.markers ≠ []
  distinct : m.markers.Nodup
  fresh : ∀ n, n ∈ m.markers → n ∉ s.used
  available : m.consumed ≤ s.live
  balanced : m.consumed = m.created + m.withdrawal + m.fee

def stage (s : Book) (m : Move) : Book :=
  { s with
    backing := s.backing - m.fee
    live := s.live - m.consumed + m.created
    due := s.due + m.withdrawal
    fees := s.fees + m.fee
    used := m.markers ++ s.used }

def release (s : Book) : Book :=
  { s with
    backing := s.backing - s.due
    due := 0
    paid := s.paid + s.due }

structure Evidence where
  funders : List Nat
  signed : List Nat
  confirmed : Bool  -- exact agreed transaction in the selected chain

def AllSigned (e : Evidence) : Prop :=
  e.funders ≠ [] ∧ ∀ f, f ∈ e.funders → f ∈ e.signed

inductive Step : Mode → Evidence → Book → Book → Prop where
  | record {s m e} (ok : Valid s m) (externalFee : m.fee = 0) :
      Step .stock e s (stage s m)
  | close {s : Book} {e : Evidence} (empty : s.live = 0)
      (agreed : AllSigned e) (mined : e.confirmed = true) :
      Step .stock e s (release s)
  | update {s m} {e : Evidence} (ok : Valid s m) (clear : s.due = 0)
      (mined : e.confirmed = true) :
      Step .pool e s (release (stage s m))

inductive Trace (mode : Mode) : Book → Book → Prop where
  | start (s : Book) : Trace mode s s
  | extend {a b c e} (past : Trace mode a b) (next : Step mode e b c) : Trace mode a c

def Covered (s : Book) : Prop := s.backing = s.live + s.due
def total (s : Book) : Nat := s.backing + s.paid + s.fees
def Safe (a b : Book) : Prop :=
  Covered b ∧ total b = total a ∧ ∀ n, n ∈ a.used → n ∈ b.used

private theorem compose {a b c} (ab : Safe a b) (bc : Safe b c) : Safe a c :=
  ⟨bc.1, bc.2.1.trans ab.2.1, fun n hn => bc.2.2 n (ab.2.2 n hn)⟩

private theorem stageSafe {s m} (h : Covered s) (ok : Valid s m) :
    Safe s (stage s m) := by
  have h₁ := ok.available
  have h₂ := ok.balanced
  unfold Covered at h
  refine ⟨?_, ?_, ?_⟩
  · simp only [Covered, stage]
    omega
  · simp only [total, stage]
    omega
  · exact fun _ hn => List.mem_append.mpr (Or.inr hn)

private theorem releaseSafe {s} (h : Covered s) : Safe s (release s) := by
  unfold Covered at h
  refine ⟨?_, ?_, fun _ hn => hn⟩
  · simp only [Covered, release]
    omega
  · simp only [total, release]
    omega

private theorem stepSafe {mode e s t} (h : Covered s) (step : Step mode e s t) :
    Safe s t := by
  cases step with
  | record ok _ => exact stageSafe h ok
  | close _ _ _ => exact releaseSafe h
  | update ok _ _ =>
    have intermediate := stageSafe h ok
    exact compose intermediate (releaseSafe intermediate.1)

theorem conserve {mode a b} (path : Trace mode a b) : Covered a → Safe a b := by
  induction path with
  | start => exact fun h => ⟨h, rfl, fun _ hn => hn⟩
  | extend _ next ih =>
    intro h
    have prior := ih h
    exact compose prior (stepSafe prior.1 next)

theorem recordMarkers {s : Book} {m : Move} {n : Nat} (hn : n ∈ m.markers) :
    n ∈ (stage s m).used ∧ n ∈ (release (stage s m)).used := by
  have saved : n ∈ (stage s m).used := List.mem_append.mpr (Or.inl hn)
  exact ⟨saved, saved⟩

theorem noReuse {mode a b n} {m : Move} (path : Trace mode a b) (h : Covered a)
    (used : n ∈ a.used) (again : n ∈ m.markers) : ¬ Valid b m := by
  intro ok
  exact ok.fresh n again ((conserve path h).2.2 n used)

-- Any positive stock payout exhausts that round's backing.
theorem stockCredit {e a b} (step : Step .stock e a b) (h : Covered a)
    (paid : b.paid ≠ a.paid) :
    a.live = 0 ∧ AllSigned e ∧ e.confirmed = true ∧
    b.backing = 0 ∧ b.paid = a.paid + a.backing := by
  cases step with
  | record _ _ => exact False.elim (paid rfl)
  | close empty agreed mined =>
    unfold Covered at h
    refine ⟨empty, agreed, mined, ?_, ?_⟩
    · simp only [release]
      omega
    · simp only [release]
      omega

-- A valid pool withdrawal does not require any funder signature in this model.
-- Constructing a witness, fee sufficiency, inclusion and liveness are external.
theorem poolCredit {s : Book} {m : Move} (h : Covered s) (ok : Valid s m)
    (clear : s.due = 0) :
    ∃ t, Step .pool ⟨[], [], true⟩ s t ∧ t.paid = s.paid + m.withdrawal ∧
      t.live = t.backing ∧ t.backing + m.withdrawal + m.fee = s.backing := by
  have h₁ := ok.available
  have h₂ := ok.balanced
  unfold Covered at h
  refine ⟨release (stage s m), .update ok clear rfl, ?_, ?_, ?_⟩
  · simp [release, stage, clear]
  · simp only [release, stage]
    omega
  · simp only [release, stage]
    omega

-- An element stands for one complete serialized bitcoin transaction,
-- including witnesses. The funding history and signed roster are checked
-- separately. Recovery can only supply the missing publication suffix.
abbrev Publication := List (List UInt8)

def resumePublication (saved active : Publication) : Option Publication :=
  if active = saved.take active.length then
    some (saved.drop active.length)
  else none

theorem exactRecovery {saved active pending : Publication}
    (ok : resumePublication saved active = some pending) :
    active ++ pending = saved := by
  unfold resumePublication at ok
  split at ok
  · rename_i hPrefix
    have hSuffix := Option.some.inj ok
    calc
      active ++ pending = saved.take active.length ++ pending :=
        congrArg (fun xs => xs ++ pending) hPrefix
      _ = saved.take active.length ++ saved.drop active.length :=
        congrArg (fun xs => saved.take active.length ++ xs) hSuffix.symm
      _ = saved := List.take_append_drop _ _
  · contradiction

theorem refuseConflict {saved active : Publication}
    (conflict : active ≠ saved.take active.length) :
    resumePublication saved active = none := by
  simp [resumePublication, conflict]

-- One confirmed pool spend or one pending stock spend can create two
-- recipient notes. Explicit amounts must account for the entire input.
def twoRecipients (input fee first second : Nat) : Prop :=
  0 < first ∧ 0 < second ∧ fee ≤ input ∧ input - fee = first + second

theorem pairedConservation {input fee first second : Nat}
    (ok : twoRecipients input fee first second) :
    input = first + second + fee ∧ first < input ∧ second < input := by
  unfold twoRecipients at ok
  omega

-- A fee output belongs to the publisher. The publisher pays its own
-- collection fee out of that output. Adding the entire output to the
-- miner total would count that specific fee twice.
theorem publicationCost {minerBefore gross collection : Nat}
    (funded : collection ≤ gross) :
    minerBefore + collection + (gross - collection) = minerBefore + gross := by
  omega

-- Pending paths consist of a confirmed prefix, a matching mempool prefix
-- and the unsent suffix. A mempool entry confers no confirmed credit.
theorem relaySuffix {saved active rest seen pending : Publication}
    (chain : resumePublication saved active = some rest)
    (pool : resumePublication rest seen = some pending) :
    active ++ (seen ++ pending) = saved := by
  rw [exactRecovery pool, exactRecovery chain]

-- One earlier closing transaction may still be valid on Bitcoin. Only
-- the recipient has it in this model. A later receipt makes the old
-- balance strictly smaller than the amount the receiver has accepted.
def newBalance (old addition balance capacity : Nat) : Prop :=
  0 < addition ∧ old + addition = balance ∧ balance < capacity

theorem claimGrows {old addition balance capacity : Nat}
    (ok : newBalance old addition balance capacity) :
    old < balance ∧ capacity - balance + balance = capacity := by
  unfold newBalance at ok
  omega

-- These inequalities describe the two wallet admission rules. Inclusion
-- in the next block is an assumption about miners outside this model.
theorem closingWindow {tip margin height delay : Nat}
    (positive : 0 < margin) (admit : tip + margin < height + delay) :
    tip + 1 < height + delay := by
  omega

-- Use confirmation heights from the same selected branch. A deposit
-- confirmed at h has depth tip + 1 - h. An unspent output, a valid claim
-- and each requested minimum depth are separate preconditions.
def blocksLeft (tip delay : Nat) : List Nat → Nat
  | [] => delay
  | h :: hs => min (delay - (tip + 1 - h)) (blocksLeft tip delay hs)

-- The minimum of all local countdowns covers exactly the candidate
-- blocks strictly before EVERY refund. This applies again after a reorg
-- with the new tip and heights, regardless of funding order.
theorem sharedWindow {tip delay offset : Nat} (heights : List Nat)
    (positive : 0 < offset) (bounded : offset ≤ delay)
    (confirmed : ∀ h ∈ heights, h ≤ tip) :
    offset ≤ blocksLeft tip delay heights ↔
      ∀ h ∈ heights, tip + offset < h + delay := by
  induction heights with
  | nil => simp [blocksLeft, bounded]
  | cons h hs ih =>
    have first : h ≤ tip := confirmed h (by simp)
    have rest : ∀ n ∈ hs, n ≤ tip := by
      intro n hn
      exact confirmed n (by simp [hn])
    have splitBound : offset ≤ blocksLeft tip delay (h :: hs) ↔
        offset ≤ delay - (tip + 1 - h) ∧ offset ≤ blocksLeft tip delay hs := by
      rw [blocksLeft, Nat.min_def]
      split <;> omega
    rw [splitBound, ih rest]
    constructor
    · rintro ⟨hh, tail⟩ n hn
      rcases List.mem_cons.mp hn with eq | more
      · subst n
        omega
      · exact tail n more
    · intro all
      have before := all h (by simp)
      exact ⟨by omega, fun n hn => all n (by simp [hn])⟩

-- At the next block boundary the payer's relative delay and the
-- recipient's uncontested window use the same off-by-one convention.
theorem refundNext {height tip delay : Nat} (seen : height ≤ tip) :
    delay ≤ tip + 1 - height ↔ height + delay ≤ tip + 1 := by
  omega

-- Model a resumed wallet with an already accepted history and a lower
-- bound on the age throughout replay. A missing position cannot authorize
-- new activity beyond the limit. The block clock and the binding to the
-- preceding note root are preconditions outside this model.
inductive Review (cap ageLimit startAge : Nat) (saved : Publication) :
    Publication → Nat → Prop where
  | start {principal : Nat} : principal ≤ cap → Review cap ageLimit startAge saved [] principal
  | step {seen : Publication} {balance value age : Nat} {envelope : List UInt8} :
      Review cap ageLimit startAge saved seen balance →
      startAge ≤ age → value ≤ cap →
      (age ≤ ageLimit ∨ saved[seen.length]? = some envelope) →
      Review cap ageLimit startAge saved (seen ++ [envelope]) value

-- A replay that starts and stays beyond the limit cannot extend, replace
-- or reorder any entry. It may stop early at a selected checkpoint.
theorem lateWindow {cap ageLimit startAge balance : Nat} {saved seen : Publication}
    (old : ageLimit < startAge) (reviewed : Review cap ageLimit startAge saved seen balance) :
    (∀ i : Nat, i < seen.length → saved[i]? = seen[i]?) ∧ balance ≤ cap := by
  induction reviewed with
  | start bound => exact ⟨by simp, bound⟩
  | @step prior _ _ age envelope _ later bound allowed ih =>
    refine ⟨?_, bound⟩
    intro i hi
    by_cases h : i < prior.length
    · rw [List.getElem?_append_left h]
      exact ih.1 i h
    · have pos : i = prior.length := by
        simp only [List.length_append, List.length_cons, List.length_nil] at hi
        omega
      subst i
      rw [List.getElem?_append_right (Nat.le_refl _)]
      have expired : ¬ age ≤ ageLimit := by omega
      simpa using allowed.resolve_left expired

-- A split allocates the entire sum to its children and its fee. Expand a
-- tree one level at a time. Only confirmed splits enter this accounting.
inductive ExitTree where
  | payout (value : Nat)
  | split (fee : Nat) (left right : ExitTree)

def cost : ExitTree → Nat
  | .payout _ => 0
  | .split fee l r => fee + cost l + cost r

def payouts : ExitTree → Nat
  | .payout n => n
  | .split _ l r => payouts l + payouts r

def locked : ExitTree → Nat
  | .payout n => n
  | .split fee l r => locked l + locked r + fee

theorem splitConservation (tree : ExitTree) : locked tree = payouts tree + cost tree := by
  induction tree with
  | payout n => simp [locked, payouts, cost]
  | split fee l r il ir =>
    simp only [locked, payouts, cost, il, ir]
    omega

-- One recorded request, followed by arbitrary retries. A result of none
-- means the signer stopped before persisting bytes. A crash may truncate
-- this list anywhere. The encrypted journal itself must survive unchanged.
structure Decision where
  request : Nat
  result : Option Nat

def resumeKey (d : Decision) : List (Nat × Option Nat) → Decision
  | [] => d
  | a :: rest =>
      if d.result = none ∧ a.1 = d.request then
        resumeKey { d with result := a.2 } rest
      else resumeKey d rest

-- Once the intent is durable, even a competing refund cannot change it.
-- Any new bytes must come from a completion for that original request.
theorem firstDecision (d : Decision) (attempts : List (Nat × Option Nat)) :
    (resumeKey d attempts).request = d.request ∧
    (d.result ≠ none → resumeKey d attempts = d) ∧
    ∀ r, (resumeKey d attempts).result = some r →
      d.result = some r ∨ (d.request, some r) ∈ attempts := by
  induction attempts generalizing d with
  | nil => exact ⟨rfl, fun _ => rfl, fun _ h => Or.inl h⟩
  | cons a rest ih =>
    simp only [resumeKey]
    split
    · rename_i ok
      have nextStep := ih { d with result := a.2 }
      refine ⟨nextStep.1, fun no => (no ok.1).elim, ?_⟩
      intro r h
      right
      apply List.mem_cons.mpr
      rcases nextStep.2.2 r h with now | later
      · exact Or.inl (Prod.ext ok.2.symm (Eq.symm now))
      · exact Or.inr later
    · refine ⟨(ih d).1, (ih d).2.1, ?_⟩
      intro r h
      exact ((ih d).2.2 r h).imp_right (fun member => List.mem_cons.mpr (Or.inr member))

-- A stopped driver keeps only the successful prefix in each phase.
-- The normal driver needs every matching review, then every durable
-- signature, before it can request even the first public input.
def successes (ok : Nat → Bool) : List Nat → List Nat
  | [] => []
  | i :: rest => if ok i then i :: successes ok rest else []

private theorem allPassed {ok : Nat → Bool} {members : List Nat}
    (full : successes ok members = members) : ∀ i, i ∈ members → ok i = true := by
  induction members with
  | nil => simp
  | cons f fs ih =>
    by_cases ready : ok f = true
    · have tail : successes ok fs = fs := by simpa [successes, ready] using full
      intro i member
      rcases List.mem_cons.mp member with same | later
      · simpa only [same] using ready
      · exact ih tail i later
    · simp [successes, ready] at full

def handoff (members : List Nat) (id : Nat) (review : Nat → Option Nat)
    (saved delivered : Nat → Bool) : List Nat :=
  if successes (fun i => review i == some id) members = members then
    if successes saved members = members then successes delivered members else []
  else []

-- A partial handoff suffices for this implication. Explicit manual exports
-- outside this driver are separate. There is no assumption of inclusion.
theorem driverRelease {members id review saved delivered}
    (out : handoff members id review saved delivered ≠ []) :
    (∀ i, i ∈ members → review i = some id ∧ saved i = true) ∧
    AllSigned ⟨members, successes saved members, false⟩ := by
  unfold handoff at out
  split at out
  · rename_i agreed
    split at out
    · rename_i signed
      have active : members ≠ [] := by
        intro empty
        subst members
        exact out rfl
      constructor
      · intro i hi
        exact ⟨by simpa using allPassed agreed i hi, allPassed signed i hi⟩
      · exact ⟨active, fun _ hi => by simpa only [signed] using hi⟩
    · exact (out rfl).elim
  · exact (out rfl).elim

-- If the short redemption actually confirms within the reserved window,
-- there is another entire margin before the other side can refund. No
-- bound on inclusion, observation time or reorg depth is assumed.
theorem exchangeWindow {tip margin shortEnd longEnd disclosed : Nat}
    (positive : 0 < margin) (ready : tip + margin < shortEnd)
    (order : shortEnd + margin < longEnd)
    (included : disclosed ≤ tip + margin) :
    tip + 1 < shortEnd ∧ disclosed < shortEnd ∧ disclosed + margin < longEnd ∧
    margin ≤ longEnd - (disclosed + 1) := by
  omega

-- Consider just one group balance, its fixed fee and a known width.
-- With a single denomination the balance pins down every payout.
theorem oneDenomination {width fee x y : Nat} (positive : 0 < width)
    (same : width * x + fee = width * y + fee) : x = y :=
  Nat.eq_of_mul_eq_mul_left positive (Nat.add_right_cancel same)

-- In a two-amount group each denomination occurs the same number of
-- times. Assume every value at or above the floor is collectable. This
-- statement gives no uncertainty against knowledge of other payments,
-- how the groups were chosen, the payout scripts or the complete list.
theorem twoDenominations {copies fee floor low high : Nat}
    (positive : 0 < copies) (valid : floor ≤ low) (order : low < high) :
    (3 ≤ high - low ∨ floor < low) ↔
    ∃ x y : Nat, floor ≤ x ∧ x < y ∧ x ≠ low ∧ x ≠ high ∧ y ≠ low ∧ y ≠ high ∧
      copies * (x + y) + fee = copies * (low + high) + fee := by
  constructor
  · rintro (gap | room)
    · have total : low + 1 + (high - 1) = low + high := by omega
      exact ⟨low + 1, high - 1, by omega, by omega, by omega, by omega, by omega, by omega,
        by rw [total]⟩
    · have total : low - 1 + (high + 1) = low + high := by omega
      exact ⟨low - 1, high + 1, by omega, by omega, by omega, by omega, by omega, by omega,
        by rw [total]⟩
  · rintro ⟨x, y, hx, hxy, other, _, _, _, same⟩
    have total : x + y = low + high :=
      Nat.eq_of_mul_eq_mul_left positive (Nat.add_right_cancel same)
    omega

-- A class consists of the payouts with the same amount and input count.
-- Within a width (one or two input notes), either a class takes all slots
-- or at least a minimum group of other payouts must fit beside it.
def groupUnit (floor width : Nat) : Nat :=
  if width < floor + floor then width
  else if width = floor + floor then floor
  else 1

def fitsWidth (floor width : Nat) (groups : List (Nat × Nat)) : Prop :=
  ∀ g ∈ groups, floor ≤ g.1 ∧ (g.1 = width ∨ g.1 + floor ≤ width)

def groupSats : List (Nat × Nat) → Nat
  | [] => 0
  | (count, sats) :: tail => count * sats + groupSats tail

theorem groupSubtotal {floor width : Nat} {groups : List (Nat × Nat)}
    (fits : fitsWidth floor width groups) :
    groupUnit floor width ∣ groupSats groups := by
  induction groups with
  | nil => exact Nat.dvd_zero _
  | cons head tail ih =>
    rcases head with ⟨count, sats⟩
    have bound := fits (count, sats) (by simp)
    change floor ≤ count ∧ (count = width ∨ count + floor ≤ width) at bound
    have multiple : groupUnit floor width ∣ count := by
      unfold groupUnit
      split
      · exact ⟨1, by omega⟩
      · split
        · rcases bound.2 with h | h
          · exact ⟨2, by omega⟩
          · exact ⟨1, by omega⟩
        · exact Nat.one_dvd _
    have rest : fitsWidth floor width tail :=
      fun g h => fits g (List.mem_cons_of_mem _ h)
    exact Nat.dvd_add (Nat.dvd_trans multiple ⟨sats, rfl⟩) (ih rest)

-- A failed divisibility test rules out a closing assignment. Passing it
-- alone cannot establish that the wallets can realize any particular one.
theorem matchingPrincipal {floor a b : Nat} {single paired : List (Nat × Nat)}
    (one : fitsWidth floor a single) (two : fitsWidth floor b paired) :
    Nat.gcd (groupUnit floor a) (groupUnit floor b) ∣
      groupSats single + groupSats paired :=
  Nat.dvd_add
    (Nat.dvd_trans (Nat.gcd_dvd_left _ _) (groupSubtotal one))
    (Nat.dvd_trans (Nat.gcd_dvd_right _ _) (groupSubtotal two))

-- If each transfer delivers at most one note per wallet, even including
-- change, public counts bound the closing frames. Use surviving = 0
-- when all funders pay first, and 1 otherwise. Distinct invoices are
-- a wallet rule.
theorem walletFrames {surviving payments notes live exits paired single : Nat}
    (received : notes ≤ surviving + payments)
    (total : exits ≤ live ∧ live ≤ 2 * exits)
    (own : notes = 2 * paired + single) (one : single ≤ 1)
    (pairs : paired ≤ live - exits) (singles : single ≤ 2 * exits - live) :
    paired + single ≤ min
      ((live - exits) + (if live - exits < exits then 1 else 0))
      ((surviving + payments + (if live - exits < exits then 1 else 0)) / 2) := by
  split <;> omega

#print axioms walletFrames
#print axioms groupSubtotal
#print axioms matchingPrincipal
#print axioms oneDenomination
#print axioms twoDenominations
#print axioms firstDecision
#print axioms driverRelease
#print axioms exchangeWindow
#print axioms publicationCost
#print axioms relaySuffix
#print axioms claimGrows
#print axioms closingWindow
#print axioms sharedWindow
#print axioms refundNext
#print axioms lateWindow
#print axioms splitConservation

#print axioms exactRecovery
#print axioms refuseConflict
#print axioms pairedConservation
#print axioms conserve
#print axioms recordMarkers
#print axioms noReuse
#print axioms stockCredit
#print axioms poolCredit

end Settlement
