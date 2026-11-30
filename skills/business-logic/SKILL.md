---
name: business-logic
description: Business-logic vulnerability patterns - workflow bypass, state machine abuse, parameter tampering on price/quantity/role, limit and quota bypass, referral/reward abuse, race conditions with single-packet sync, idempotency failures - and invariant-based proof. Load for checkout, wallet, subscription, quota, invite and approval flows.
---
# Business logic

## Start from invariants
List what must always be true, then try to make it false: totals, balances, one-per-user rules, ownership, approval before action, plan limits, uniqueness.

## Pattern catalogue
- **Workflow / state machine:** skip, repeat or reorder steps. Call `confirm` before `pay`. Reuse a completed transaction id. Change state from `cancelled` back to `active`.
- **Parameter tampering:** price, quantity (negative, zero, fractional, huge), currency, discount percent, shipping cost, `plan_id`, `trial_days`, `seats`, `role`.
- **Rounding and units:** cents vs units, floating-point rounding on repeated small transfers, currency conversion round-trips.
- **Limits:** per-request vs per-account checks, UI-only limits, batch or alias multiplication, async jobs that check after acting.
- **Idempotency:** retries that double-apply (no idempotency key), webhooks replayable, refunds not tied to captures.
- **Races (single-packet attack):** redeem, transfer, vote, invite and limit checks done as "read then write" without a lock. Use `m0n exp race` with a read-back invariant.
- **Trust in the client:** `isPremium` in local state, prices computed client-side, signed-looking but unsigned descriptors.
- **Rewards and referrals:** self-referral (email `+alias`), rewards before verification, rewards kept after a cancel or refund.
- **Invites and memberships:** accepting an invite meant for another email, an invite token reused across orgs, role chosen by the invitee.

## Proof
A read-back from an authorised view that shows the broken invariant, on your own accounts, with the smallest values. No real money unless the program provides test instruments and the operator approves.
