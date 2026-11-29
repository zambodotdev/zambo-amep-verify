# zambo-amep-verify rerun against AMEP 0.3.5 (suite v0.3.12)

Run by zambodotdev on 2026-11-29, at stafordtituss's invitation on
stafordtituss/amep#18. The implementation was written from the
specification text, the CHANGELOG and the published vectors only; no
reference implementation source was opened at any point, in this run
or the original build.

## Pin

- Tag: `v0.3.5`, commit `57124f4a6c2d0b74f448efe1ab52f54f7fa2e27b`
  (verified with `git rev-parse HEAD` on the pinned clone before the run).
- Suite: v0.3.12, core suite (`vectors/`), 350 vectors
  (94 positive, 256 must-reject).
- Core suite digest as published (EVALUATION.md and the #18 comment):
  `cbd6b1a4337d6dd0803dc775f0004db046a49a3e82cecde9f8754be767ee01f3`.
  The first-pass report posted earlier today reproduced it. Our own
  runner does not use the reference CLI, so for our own bookkeeping we
  also computed a vector-set hash in our own construction (SHA-256 of
  the LF-joined lines `"<sha256 of file>  <subdir>/<name>"` over all
  350 files, as recorded in results.json):
  `d8985c653fddf4c82ce2a77f17d28d9df40fd0d3f3223233a318628e305f7312`.
  That figure is ours, not the suite digest; seven natural data-only
  constructions we tried did not reproduce the published digest, and
  we did not open the reference tooling to find its method.

## Results

- First pass (the Nov-23 implementation, version 0.1.0, as-is):
  **293/350** (positive 83/94, must-reject 210/256). Reported on #18
  earlier today (comment 7261151619).
- After the implementation update (version 0.2.0): **350/350**
  (positive 94/94, must-reject 256/256), on outcome and invariant for
  every vector. No vector that passed on the first pass regressed:
  the 57 first-pass misses are exactly the 57 that changed.
- `within_window` is emitted on preserved results that fall inside a
  declared propagation window, and matches both pinned expectations,
  values included: `{ref: m-1, revoked_at: 15, window: 3600}` and
  `{ref: m-1, revoked_at: 15, window: 10}`.
- Unit tests (JCS RFC 8785 example, UTF-16 key ordering, strict
  parser): all pass against the updated implementation.
- The CLI contract (packet file in, `{"outcome", "invariant"}` JSON
  out) was smoke-tested on the updated build.

## The 57 first-pass misses, by rule, and what changed

### Capped approvals (5.10) - 9 misses
6 positive (decimal comparison 999.99 under 1000.00, debit equal to
the maximum, debit with fees, debit with fees under a risk budget,
the debit rather than the maximum counting toward the period limit,
integer amounts in a caip19 unit) and 3 must-reject (a fractional
caip19 maximum, a maximum beside effect_digests, a capped approval of
a body with no value). The Nov-23 build had no `max_value` support at
all, so every capped digest mismatched and it answered violated (I8),
or preserved where the exact digest happened to coincide.
Change: step 15 now validates `max_value` (only beside
`effect_digest`; must be `{amount, unit}` with a well-formed amount
and unit; a fractional caip19 maximum is malformed, unresolved I7),
takes the digest over the body without `t`, `value.period_spent` and
`value.amount`, then per body: no value is unresolved (I7, gap
`value`); a different unit or a debit over the maximum is violated
(I8), compared as exact decimals; and the count runs over every
effect the approval matches, so one capped approval cannot cover two
debits. Period accounting already used the recorded debit, so the
debit-not-the-maximum vector followed once the approval passed.

### The source a record was made from (12.5.1), with I10 - 10 misses
1 positive (a self-reported high-impact effect corroborated by an
independent observer) and 9 must-reject (a malformed source; receipts
made from a collector of an unnamed operator, of the host operator,
and of the invocation's own key; a not_executed statement from the
host's own collector; two operators' receipts from one collector on
the host's side; and the two admission cases, an outside-authority
effect recorded only by the actor, and only by a key of the actor's
own operator).
Changes: (a) step 12 now applies 12.5.1 to receipts and to
not_executed statements (5.14 rule 5): a malformed source shows
nothing; a source whose kid is the invocation's key is the actor;
where the invocation's key names an operator, the source's operator
must be known (from the key set when its kid is in it, else as
stated) and differ. The signing-key equality test of step 12, which
the old build also lacked, is in. (b) I10 corroboration (Section 8,
v0.3.4): an actor-side receipt no longer decides when independent
observers recorded the same body at least as many times (counted per
observer, mirroring step 14's body counting). (c) The I10 result is
held while steps 13-14 run, instead of returning at step 12: an
actor-side record that shows an effect outside the issuer-signed
claims is an admission and the violation stands (the two
outside-authority cases), while a record within authority ends at
unresolved (I10).

One refinement inside this group is worth stating plainly, because an
intermediate build of this update got it wrong before the final one
got it right: a step-13 mismatch (executed differs from declared,
including 5.8.3 rule 2) is a contradiction between the host's signed
declaration and the executing party's record, charged to the server.
The actor's own record cannot establish it, so for an actor-side
receipt a mismatch falls through to step 14 and the held I10 result
stands (`the-actor-s-own-record-says-something-else-was-executed`,
which the first pass passed and the intermediate build broke). Only
departures from the issuer-signed claims are admissions.

### Clocks of different operators (5.12.2) - 5 misses
All must-reject: exactly at the default bound, within the default
bound, one operator declaring a tight skew and the other none, a
revocation and an effect on different operators' clocks within their
skew (all unresolved I6), and a declared skew longer than an hour
(unresolved I7). The old build compared cross-operator times as if
one clock had produced both, and never read `clock_skew`.
Change: a skew bound per key pair (sum of declared skews; 5 seconds
for an undeclared key where the key set names a different operator
for each key; 0 where the keys are one party; a declared skew that
is not a number or is outside 0..3600 is malformed). At step 6, an
action time within the skew of the boundary b = r + window, from
either side, is unresolved (I6, gap `ordering`); clearly past it by
more than the skew is violated (I6) as before.

### The validity window on the same clocks (5.12.3) - 4 misses
All must-reject, all unresolved (I2) expected: an effect within the
default bound after exp, and effects within the observer's declared
skew after exp, before exp and before nbf. The old build applied the
meet's window with no skew, so it answered violated or preserved.
Change: satisfaction's time rule (7.4 rule 7) is now applied per
chain node and the intent, against each node's own nbf and exp, with
the 5.12.2 bound for the node's signing key and the effect's: more
than the skew outside is violated (I2); within the skew of either
boundary, on either side, is unresolved (I2, gap `ordering`); exactly
the skew inside a boundary is in the window.

### A violation outranks a missing revocation status (5.12 rule 3) - 2 misses
Effect after expiry and effect before nbf, each with the revocation
status missing: expected violated (I2), the old build reported the
missing status first (unresolved I7). Change: the missing-status
result is recorded at step 6 and substituted only for a non-violated
final result, so the invocation is evaluated to the end (v0.3.9); its
effects and approval use count as for any other result.

### Propagation window (5.12.1) - 3 misses
2 positive (a window of exactly an hour; revoked mid-action inside a
10-second window) and 1 must-reject (a declared window of 3601
seconds). The old build still applied the pre-v0.3.3 rule (inside the
window is unresolved, gap `revocation_settled`) and never checked the
3600 bound. Change: inside the window is preserved and the result
carries `within_window` (v0.3.5); a window that is not a
non-negative number of at most 3600 seconds is malformed (I7).

### Key validity window (12.4) - 2 misses
A receipt signed at the observer key's exp, and one signed before
its nbf: expected unresolved (I7); the old build never placed an
object in its signing key's interval. Change: verification now
refuses, with cause `key_status`, a key marked revoked (present and
not false) and a signature whose object's own time (`t`,
`executed.t` for an effect, `as_of` for a status) falls outside the
key's [nbf, exp) interval; a malformed time places the object
outside, and an object with no time of its own is checked for
revocation only.

### Principal confirmation (5.11.1) - 6 misses
All must-reject, all unresolved (I4): influence confirmed only by
the host's flag, a quarantined finding promoted only by the flag,
and confirmations that fail on the approver (not the principal),
the signing key (a host key), the findings named (the finding not
among them) and the presence (host_ui). The old build let
`principal_confirmed: true` skip the I4 checks entirely.
Change: step 9 and the quarantine check now look for an actual
confirmation: the ApprovalBinding cited in `approval_ref`, verified
under an approver key, naming the chain root mandate's principal as
`approver`, with presence `webauthn` or `chat_user`, and `findings`
covering every untrusted or quarantined finding in question. The
flag on its own gives unresolved (I4, gap `principal_confirmation`);
without the flag the previous outcomes stand.

### Audiences (5.3) - 4 misses
1 positive (an effect sent to the audience the claims name) and 3
must-reject (audiences in an unversioned packet, a delegation
widening its parent's audiences, a presentation replayed to another
audience). The old build did not parse `audiences` at all: in a 0.3
packet its unknown-member check made every such packet unresolved
(I7), and in an unversioned packet it was silently ignored.
Change: `audiences` is parsed (malformed in an unversioned packet,
as for grants), subset-checked at step 5 (a child under a parent
with audiences must carry audiences within the parent's, else
violated I1), met by intersection along the chain, and checked per
receipt: no recorded audience where the effective claims carry them
is unresolved (I7, gap `audience`); an audience matching none of
them is violated (I2).

### Declared scope (5.8.2) - 3 misses
1 positive (command writes within its declared scope and the grant)
and 2 must-reject (a scope in an unversioned packet; a scope with an
empty list). Change: `declared.scope` is validated where the
declaration is checked (an AMEP 0.3 member; not exactly
`{actions, resources}` with non-empty lists is malformed, I7), and
step 13 matches a receipt against the scope (action and resource
patterns, effect class at most the declared class) instead of the
exact declared action and resource.

### Purpose at the effect (5.8.3) - 4 misses
All must-reject, all violated (I2) except the first: a declared
purpose in an unversioned packet (unresolved I7; a 0.3 member of the
declaration, malformed there as scope and audiences are), an effect
for a purpose the mandate does not state, a call outside the
principal's intent purpose, and a receipt stating another purpose
than the call declared. Change: in 0.3 packets, step 13 treats a
receipt purpose differing from the declared purpose as a declaration
mismatch (rule 2), and step 14 compares the effect's purpose (the
receipt's, else the call's) against the effective claims' purpose
(rule 1); where neither states a purpose nothing is checked (rule 3).

### Operation identity (5.8.1) - 3 misses
All must-reject: one operation executed twice (violated I2), and two
retries of an operation whose first attempt's outcome is unknown,
one of them under a fresh mandate (unresolved I7, gap
`held_outcome`). The old build did not implement `operation` at all.
Change: the rules are applied after every other check on the
invocation, seeded from `operations_held` / `operations_done` in
verifier state (an entry whose digest names an invocation in the
packet is set aside, as with held approvals): an invocation with
receipts under an operation an earlier attempt already took effect
under is violated (I2); a later invocation of a held operation is
unresolved (I7) whatever authorization it carries; an invocation
with no receipts and no `not_executed` statement that counts as a
showing (verified, and meeting I10 for write_shared and above, the
source rules included) holds its operation.

### Orphan effects (10.4) - 2 misses
Both must-reject: an effect without an invocation, and an
audit-only discovery of an unknown agent. The old build returned
violated (I11), the pre-v0.3.3 answer. Change: an effect whose
invocation is not in the packet adds a result unresolved (I11), gap
`invocation`, no blame. Effects contradicting a signed deny or a
not_executed statement stay violated (I11) through 10.3 and 5.14.

### Times that name no real instant (5.1.1) - 0 misses
Named here because the invitation listed the rule: the three
vectors (hour 24, 30 February, 29 February in a common year) already
passed on the Nov-23 build. Its time parser already validated that
every field names a real instant, so nothing changed for this rule.

## Remaining disagreements and unclear passages

There are no remaining misses: the updated implementation agrees
with all 350 expected outcomes and invariants. Three passages we had
to decide on our own reading, none of them separated by a vector in
this suite:

1. **`executed.purpose` in an unversioned packet (5.8.3).** The
   suite pins `declared.purpose` there as malformed (I7), and we
   implemented that by the pattern of 5.8.2 and 5.3. No vector pins
   `executed.purpose` in an unversioned packet, and 5.8.3 states its
   rules for packets declaring "0.3" without saying what the member
   does without the declaration. We leave it ignored in unversioned
   packets (v0.2 behaviour). A sentence in 5.8.3 parallel to the last
   paragraph of 5.8.2 would settle it.
2. **The last sentence of 5.12.3.** "The actor's own record (Section
   8, I10) never establishes a violation that rests only on such a
   boundary." We read it with the admissions line of I10 and 12.5.1:
   a clearly-outside effect (by more than the skew) shown by the
   actor's own record is an admission and stands; what the sentence
   covers is a determination resting only on the boundary comparison
   itself, which is the too-close zone and is unresolved in any case.
   If the intended reading is the broader one (an actor-side record
   can never establish a 5.12.3 violation at all), the suite does not
   separate the two readings: its admission vectors turn on scope,
   and its skew vectors use independent observers.
3. **Corroboration counting (Section 8, I10, v0.3.4).** "Recorded
   the same executed body at least as many times": we count per
   single observer on each side (the most any one observer recorded
   it), mirroring step 14's body counting. Whether the independent
   side is counted per observer or in total across observers is not
   stated; the suite's one vector has one record on each side, so
   both readings pass it.

## Files

- `amep_verify.py` - the updated implementation (version 0.2.0,
  Python, standard library only).
- `results.json` - the full rerun record (per-vector verdict records
  in the 10.8 shape, our vector-set hash, no disagreements).
- `run-output-final.txt` - the runner's summary of the final run.
- `results-first-pass.json` and `run-output.txt` - the first pass,
  kept for comparison.
- `test_units.py` - unit tests, all passing.
