prelude
import Trusted.MirSemantics

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def synRetryIdentity : String := "rust-path-v1::wire::syn_retry_s"

/-- RFC 6298 / Linux `tcp_syn_retries` doubling backoff from 1 s, capped at
`TCP_RTO_MAX = 120 s`, saturated at `u64::MAX`:
`1, 3, 7, 15, 31, 63, 127, 247, 367, ...` -/
def synRetrySpec (n : Nat) : Nat :=
  if n < 7 then
    2 * 2 ^ n - 1
  else
    min (2 ^ 64 - 1) (127 + (n - 6) * 120)

/-- `wire::syn_retry_s` was captured with `-Coverflow-checks=yes`, terminates
without panicking or overflowing for every `n : u64`, returns at least `1`, and
matches `synRetrySpec` exactly. -/
def property (p : Program) : Prop :=
  p.overflowChecks = true ∧
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    body.identity = synRetryIdentity ∧
    ∀ q : Query,
      ValidEntryArgsV2 body q →
      ¬ DivergesV2 (entryProgForBody p 0) q ∧
      match q.args with
      | [.scalar n] =>
        ∃ out : Out,
          BehaviorV2 (entryProgForBody p 0) q (.returned out) ∧
          1 ≤ synRetrySpec n.bits.toNat ∧
          out.ret =
            .scalar ⟨.i64, false, BitVec.ofNat 128 (synRetrySpec n.bits.toNat)⟩
      | _ => False

def specs : SpecsV2 := ⟨fun _ _ => True, property⟩

end Spec
