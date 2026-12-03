# Finding: Business Logic Error — Checkout Trusts Client-Supplied Discount

**Severity:** High
**CVSS v3.1:** 7.1 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N`)
**CWE:** CWE-840 — Business Logic Errors
**Related:** CWE-602 (Client-Side Enforcement of Server-Side Security), CWE-20 (Improper Input Validation), CWE-682 (Incorrect Calculation)
**Affected endpoint:** `POST /rest/basket/{id}/checkout`
**Affected component (white-box):** `routes/order.ts` → `calculateApplicableDiscount` (line 192)

## Description

The checkout flow derives the order discount from a `discount` value taken
directly from the request body, with no server-side validation and no upper
bound. `calculateApplicableDiscount` returns `parseInt(req.body.discount)`
whenever the field is present, bypassing the legitimate coupon validator
(`security.discountFromCoupon`).

Supplying a discount greater than 100% makes the order total **negative**. The
wallet is then charged via `WalletModel.decrement(totalPrice)` — and
decrementing by a negative number **credits** the wallet. An authenticated
attacker can therefore generate unlimited wallet funds without paying.

## Proof of Concept

1. Register and log in (self-registration is open).
2. Add any product to the basket.
3. Note the wallet balance: `GET /rest/wallet/balance` → `0`.
4. Check out with a 200% discount (below). The order is accepted.
5. Re-read the wallet balance — it has **increased** instead of being charged.

Request:

```
POST /rest/basket/6/checkout HTTP/1.1
Host: staging.juice-shop.example.com
Content-Type: application/json
Authorization: Bearer <token>

{"orderDetails":{"paymentId":"wallet","addressId":1},"discount":200}
```

The response returns HTTP 200 with `{"orderConfirmation":"...."}`, and the
wallet balance rises (e.g. `0` → `1.99`) despite no payment being made. Order
History shows an order with a negative total.

Under the hood:
```
discount = 200  →  discountAmount = basketTotal × 200/100  (twice the price)
totalPrice = basketTotal − discountAmount  →  NEGATIVE
WalletModel.decrement({ balance: negativeTotal })  →  wallet CREDITED
```

## Impact

An authenticated attacker can mint unlimited wallet credit with no payment,
resulting in direct financial loss. Side effects include inventory being
decremented on fraudulent orders, negative-total orders being persisted to the
database (data-integrity breach), and the stolen credit being reusable to buy
deluxe membership or other items.
