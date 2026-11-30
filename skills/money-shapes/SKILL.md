---
name: money-shapes
description: The shapes of money bugs that programs pay the most for and how to measure their impact credibly - free value, double spend, negative balance, price override, refund over-capture, quota theft - with the evidence each needs. Load when assessing severity or impact of business-logic findings.
---
# Money shapes

| Shape | Invariant broken | Evidence that makes it real |
|---|---|---|
| Free value | Paid feature/item obtained without payment | Read-back of the entitlement + invoice showing 0 |
| Double spend | One balance or coupon used twice | Race read-back: count of applications > 1 |
| Negative balance | Balance ≥ 0 | Balance screenshot/API read-back < 0 on own wallet |
| Price override | Charged = server price | Order record with the tampered price |
| Refund over-capture | Refund ≤ capture | Refund record > captured amount (sandbox) |
| Quota theft | Usage ≤ plan limit | Count of resources > limit on a free plan |
| Cross-account credit | Credits stay with owner | Transfer to own second account without authorisation |

**Measured impact** is the amount gained per attempt times the attempts possible (rate, automation feasibility), given the preconditions. State it in the currency the program uses. Do not extrapolate to "infinite money". State the ceiling you actually observed and what limits it.
