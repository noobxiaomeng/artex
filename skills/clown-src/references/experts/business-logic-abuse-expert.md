> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Business-Logic Abuse Mechanics Deep Dive

## When to consult

- The target enforces a workflow (order -> pay -> ship; apply -> review -> approve) and you suspect step-skipping, replay, or parameter manipulation breaks the intended invariant.
- Money, quota, inventory, coupon, or approval states are in play and one-shot value constraints ("can be used once", "non-refundable", "max 1 per user") look enforceable only in the UI.
- 知识库/logic-test.md matched; you need the mechanism taxonomy to construct a defensible, minimal-impact proof.

## Deep dive

### 1. State-machine violations

Model the business as `states x events -> transitions`. The server must reject undefined transitions. Bugs:

```
Intended:   CREATED --pay--> PAID --ship--> SHIPPED
Broken:     CREATED --ship--> SHIPPED          (event accepted out of order)
            PAID   --pay--> PAID               (replay, no idempotency)
            SHIPPED --cancel--> CREATED         (state rollback keeps side effects)
```

High-yield probes:
- Submit a later-stage event first (approve before submit; confirm before create).
- Replay an event with a fresh request (double-points, double-refund).
- Send events for a state the object can never reach legitimately (cancel an unpaid+shipped order).
- Mix two objects' ids across steps (pay order A's amount, attach to order B - object confusion between step payloads).

Mechanism: each handler validates its OWN preconditions, not the global transition table. Distributed flows (API gateway -> order service -> payment service) validate disjoint subsets.

### 2. Race windows (logic-side; full engineering in race-condition-exploitation.md)

- Check-then-act on quota: `if (remaining > 0) { grant }` without atomic compare-and-set.
- Coupon single-use enforced by a `used` flag SET AFTER the response, not atomically at validation.
- Window between payment verification and value issuance (gift card: pay webhook slow, code issued per retry).

### 3. Unit and precision abuse

| Dimension | Bug shape | Example probe (sanitized) |
|---|---|---|
| Quantity | Negative number | qty=-1 flips total sign; refunds grow |
| Quantity | Zero | bypasses availability check; still creates record |
| Quantity | Float for integer domain | qty=0.001 priced at bulk-tier rate |
| Price | Client-supplied unit price | change `price` field along with qty |
| Currency | Mismatched price/currency codes | pay 1 in minor-unit confusion (100x off) |
| Discount | Percent vs absolute flip | `discount=100` means 100 off vs 100% |
| Rate/interval | Integer division or rounding | partial-day billed as 0; accumulate fractions |
| Boundary | Off-by-one at limits | transfer limit 5000 -> send 5000.00 vs 5000.01 |
| Encoding | Amount as string "1e3", " 5", "05" | type juggling / parser mismatch tiers |

Mechanism: total is often computed at one tier and TRUSTED by another. Find the tier boundary (JS price calc -> API trust, or API quote -> payment gateway trust) and make the two disagree.

### 4. Replay and idempotency

- Idempotency keys client-controlled: reuse someone else's shape, omit, or send two different bodies under one key.
- Order/reference number guessable: replay competitor flows onto your reference space.
- Signed request (signature covers body but NOT the semantic action): sign-carry to a different endpoint or amount field set.

### 5. Proof design for logic bugs (report-grade)

1. Establish the invariant violation in words: "coupon limited to one per account; I redeemed 3 on account A".
2. Use YOUR accounts and the smallest value that still triggers (1 cent item, 1-point coupon) - the CLASS is the finding, not the magnitude.
3. Where money movement would occur, stop at the pre-execution confirmation and screenshot that state; never complete a real transfer/refund.
4. Capture the raw request pair (rejected shape vs accepted shape) - reviewers must see WHY the server accepted.

## Decision table

| Symptom | Action |
|---|---|
| Client computes totals | Replay with modified total; server-side trust if accepted |
| Steps callable out of order | Map minimal skip chain; document intended vs actual state path |
| One-shot value reusable | Quantify max reuse on your own account; stop at 3 |
| Negative qty accepted | Check refund/withdrawal direction; report sign-flip impact |
| 403 on logic move | Check whether gate is route-level; try method/param-shaped variants |

## Pitfalls

- Reporting UI-only misbehavior (frontend hides button but API also rejects) - always confirm server-side acceptance.
- Escalating a logic bug into real financial movement; the report value dies with the TOS violation.
- Confusing "works once more by race" with "works at will"; classify as race window and hand to race-condition-exploitation.md.
- Skipping the invariant statement: reviewers cannot judge a logic bug without knowing what SHOULD have held.

## See also

- 知识库/logic-test.md, 知识库/race-condition-test.md (type layer)
- references/experts/race-condition-exploitation.md (window engineering)
- references/scene/commerce-transaction.md, references/scene/payment-wallet.md, references/scene/coupon-shaped scenes under references/scene/
- rules/src-value-hunting.md (severity for money/state impact), rules/vuln-report-format.md
