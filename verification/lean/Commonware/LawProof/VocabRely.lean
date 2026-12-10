import Commonware.LawProof.VocabMore

/-!
# The rules of `Rely` and of the empty handle list over the generated vocabulary

`Bufs w hs` is a ghost of the counting layer in which one task holds `hs` (`Vocab.lean`). The
empty ghost makes `Live` hold in every world, so naming no handle is always valid (`bufs_nil`).
`Rely hs` is a step of a task outside the holder's team, from a ghost of `Bufs w hs`, with any
handles lent. `TaskStep` keeps the entries of the other tasks, adds no reference past the limit
for them, and keeps the view block of each of their entries, lent or not, which gives `rely`. A
stutter is a step of every task (`taskStep_refl`), which gives `rely_refl`.

`frame` is not here: it needs the localization of the ghost to the handles `hs`, whose `Live`
reads only cells of `foot w hs`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The empty ghost makes the counting layer hold in every world: `Inv` of no handle, no `Arc`
count and no reference past the limit. -/
theorem live_empty (w : World) : Live D (w, ⟨[], []⟩) :=
  ⟨rfl, rfl, List.nodup_nil, fun _ he => by cases he⟩

/--
`bufs_nil` of `Std/BufferLaws.lean` over the generated vocabulary: naming no handle is valid in
every world. Premises: none. Outcomes: a statement about worlds.
-/
theorem bufs_nil (w : World) : Bufs w [] := by
  refine ⟨⟨0, ⟨[], []⟩, live_empty w, ?_, [], List.Perm.refl _⟩, by canons⟩
  intro hob
  obtain ⟨_, hh⟩ := hob
  cases hh

/-- `bufs_init` of `Std/BufferLaws.lean`: `bufs_nil` at the start world. -/
theorem bufs_init (cs : List Nat) : Bufs (World.init cs) [] := bufs_nil _

/-- A step that changes nothing keeps every handle. -/
theorem kept_refl (L : List H) (j : Nat) (s : GWorld Ghost) (e : Nat × H) : Kept D L j s s e :=
  ⟨fun _ _ => rfl, .inl rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩

/-- A step that changes neither the world nor the ghost is a step of every task: `TaskStep`
allows a stutter. -/
theorem taskStep_refl (L : List H) (j : Nat) (s : GWorld Ghost) : TaskStep D L j s s := by
  intro hl
  refine ⟨hl, Nat.le_refl _, fun _ h _ => h, fun _ he => he, fun _ he hn => absurd he hn,
    ⟨[], by simp, by simp⟩, fun _ he _ => he, fun e _ _ => kept_refl L j s e,
    fun e he hj r hn => .inl ⟨e, he, hj, hn⟩, fun _ hc => .inl hc,
    fun _ _ hne _ => absurd rfl hne, rfl, Nat.le_refl _, fun _ _ hr => .inl hr,
    fun _ hlt => absurd hlt (Nat.lt_irrefl _), fun _ hc => .inl hc⟩

/--
`rely_refl` of `Std/BufferLaws.lean` over the generated vocabulary: no step is a step of another
task, here a stutter of a task outside the team of the holder of `hs`.
Premise: `Bufs w hs`. Outcomes: a statement about worlds.
-/
theorem rely_refl {w : World} {hs : List Handle} (hb : Bufs w hs) : Rely hs w w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  exact ⟨[], i, g, g, hbg, i + 1, by simp, taskStep_refl [] (i + 1) (w, g)⟩

/--
`rely` of `Std/BufferLaws.lean` over the generated vocabulary: a step of another task keeps the
handles valid and their bytes, also while some of them are lent. The step keeps the entries of
the holder (`TaskStep`: the others' entries are those before and those sent), takes no
reference past the limit for the holder, and keeps the view block of each entry of the holder
(`viewBytes_of_step`).
Premises: `Bufs w hs` and `Rely hs w w'`. Outcomes: a statement about worlds.
-/
theorem rely {w w' : World} {hs : List Handle} (hb : Bufs w hs) (hr : Rely hs w w') :
    Bufs w' hs ∧ Unmoved hs w w' := by
  obtain ⟨L, i, g, g', hbg, j, hj, hst⟩ := hr
  have hij : i ≠ j := fun h => hj (by simp [h])
  obtain ⟨hl, ho, rest, hp⟩ := hbg
  obtain ⟨hl', -, -, -, hnew, ⟨sent, hf, -⟩, -⟩ := hst hl
  have hall : ∀ e ∈ entries i hs, (e.1 != j) = true := by
    intro e he
    rw [(of_mem_entries he).1]
    simpa using hij
  have hp' : (entries i hs ++ ((rest.filter fun e => e.1 != j) ++ sent ++
      g'.held.filter fun e => !(e.1 != j))).Perm g'.held := by
    have h1 := List.filter_append_perm (fun e : Nat × H => e.1 != j) g'.held
    rw [hf] at h1
    have h2 := hp.filter (fun e : Nat × H => e.1 != j)
    rw [List.filter_append, List.filter_eq_self.mpr hall] at h2
    refine List.Perm.trans ?_ h1
    rw [← List.append_assoc, ← List.append_assoc]
    exact ((h2.append_right sent).append_right _)
  refine ⟨⟨⟨i, g', hl', ?_, _, hp'⟩, hb.2⟩, fun h hh => ?_⟩
  · intro hob
    obtain ⟨h, hh⟩ := hob
    by_cases hold : (i, h) ∈ g.over
    · exact ho ⟨h, hold⟩
    · exact hij (hnew (i, h) hh hold).1
  · exact view_congr fun e he =>
      viewBytes_of_step hst hl (hp.subset (List.mem_append_left _ (mem_entries hh he))) (.inl hij)

end Commonware.LawProof
