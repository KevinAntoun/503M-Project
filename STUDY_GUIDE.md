# Study Guide — understand every part of the project

Read this top to bottom once. Then use sections 7 and 8 to prepare the demo and the interview.

---

## 1. The big picture

* There are **two programs**: the **marketplace** (the shop) and the **payment gateway** (a fake bank).
* Each one has **its own database** (two SQLite files) and runs in **its own Docker container**.
* Buyers and sellers use **web pages**. Admin and Finance Officer use **JSON API** calls from Swagger UI.
* **Every request** goes through **one policy module** that decides "allow" or "deny".
* Money is always stored as **integer cents** (12.50 USD = `1250`).
* The browser **never** talks to the gateway. Only the marketplace server does, and every message is **signed**.

## 2. The journey of one checkout (the most important flow)

1. Buyer adds items to the cart. The cart lives in the browser (`localStorage`, file `static/cart.js`).
2. Buyer opens `/checkout`. The server puts a fresh **idempotency key** (a random UUID) in a hidden field.
3. Buyer clicks *Pay now*. The browser sends only: product IDs, quantities, address, coupon code, card label, idempotency key, CSRF token.
4. **Policy check** (`@policy_required("checkout.pay")`): RBAC says Buyer = `C`, so ABAC runs **P3** — the server loads the products from the DB and checks the buyer is not the seller.
5. **Idempotency check**: was this key already used by this buyer? Same request → return the same order (no new charge). Different request → 409.
6. **Quote** (`build_quote`): prices come from the DB, coupon is checked, discount is computed (half-up), total = subtotal − discount.
7. **Reserve inside a SAVEPOINT**:
   `UPDATE product SET stock = stock - q WHERE id = ? AND stock >= q` → must change exactly 1 row.
   `UPDATE coupon SET used_count = used_count + 1 WHERE used_count < max_uses` → must change 1 row.
   Insert a `coupon_redemption` row → `UNIQUE(coupon_id, buyer_id)` blocks a second use.
8. **Charge**: the server signs a request to the gateway with HMAC and sends the amount it computed.
9. **Verify the answer**: valid signature, fresh timestamp, same amount, currency, idempotency key, merchant, and a charge ID never used before.
10. **Approved and verified** → keep the reservations, create order **Paid** + payment row, COMMIT.
    **Anything else** → ROLLBACK TO SAVEPOINT (stock and coupon untouched), create order **Failed**, COMMIT.
11. Log `payment.charge` and `order.state_change` (Checkout → Paid / Failed).

Why the savepoint? We want stock and coupon to change **only if the payment is approved**, but we must reserve them **before** charging, otherwise two people could pay for the last item. The savepoint lets us reserve first and undo cleanly if the payment fails.

Why are races impossible? Two reasons. (a) SQLite transactions start with `BEGIN IMMEDIATE`, so only one checkout writes at a time. (b) The `UPDATE ... WHERE stock >= q` is a single atomic statement: the second checkout sees `stock = 0` and changes 0 rows. Reason (b) alone is enough on PostgreSQL too.

## 3. Files — what each one does and why

### Marketplace (`marketplace/app/`)

| File | What | Why it matters for security |
|---|---|---|
| `__init__.py` | Creates the app, connects extensions, registers routes, security headers, error handlers | CSP, no-frame, no stack traces, API exempt from CSRF (Bearer only) |
| `config.py` | Settings; reads secrets from files | No hard-coded secrets; cookie flags; rate-limit values |
| `extensions.py` | DB, login, CSRF, rate limiter; SQLite `BEGIN IMMEDIATE` hook | Race-condition protection |
| `models.py` | Tables | `CHECK` and `UNIQUE` constraints are the last line of defence (e.g. `total = subtotal - discount`, one coupon per buyer, unique charge ID) |
| `money.py` | Parse amounts to cents, half-up percentage | No floats, no negative or exponent tricks |
| `audit.py` | JSON logging | Required logging; strips control characters (no log forging) |
| `gateway_client.py` | Signs the charge request and verifies the answer | Payment verification rule |
| `security/policy_config.yaml` | RBAC matrix, ABAC assignment, guards, state machine | Change permissions without code |
| `security/policy.py` | The engine: P1–P4, SOD1, default deny, deny overrides, fail closed | The heart of access control |
| `security/authz.py` | `@policy_required` decorator, "every route must have a policy" check, Bearer token loading | Nothing can bypass the engine |
| `security/ratelimit.py` | Limits and keys | Brute-force protection |
| `services/checkout.py` | Pricing, idempotency, atomic checkout | Business logic rules |
| `services/coupons.py` | Coupon validation, discount, creation | One generic error message (no coupon oracle) |
| `services/orders.py` | Ship / confirm delivery | Atomic state transitions |
| `services/accounts.py` | Register, login, passwords, seller application, admin actions | Argon2id, lockout, session revocation |
| `services/products.py` | Product CRUD, search | Safe LIKE search, price/stock validation |
| `web/routes.py` | Pages for visitors, buyers, sellers | Thin: validate, call the service |
| `api/routes.py` | JSON API for auth, catalog, finance, admin; Swagger UI | Bearer tokens only |
| `templates/`, `static/` | HTML, CSS, cart script | Auto-escaping, `textContent`, no inline scripts |

### Gateway (`gateway/`)

| File | What |
|---|---|
| `signing.py` | HMAC helpers, timestamp freshness, constant-time compare |
| `gateway_app.py` | `POST /v1/charges`: verify signature → validate body → idempotency → approve/decline → sign response |

### Root

| File | What |
|---|---|
| `docker-compose.yml` | One command start; `secrets-init` → `gateway` (healthy) → `marketplace` |
| `scripts/make_secrets.py` | Random secrets, separate file permissions per service |
| `scripts/attack_demo.py` | 35 live attacks against a running system |
| `marketplace/openapi.yaml` | Swagger docs for **every** endpoint (a test fails if one is missing) |

## 4. Access control in plain words

**RBAC** answers: "Can this *kind* of user ever do this?" — the matrix in `policy_config.yaml`.
**ABAC** answers: "Can this user do it *on this object, right now*?" — the policies P1–P4.

The engine (`policy.py::_decide`) works like this:

1. Unknown action → deny (**DEFAULT-DENY**).
2. Suspended account → deny (**SYS-ACTIVE**). Default admin who has not changed credentials → deny everything except changing them (**SYS-FIRST-LOGIN**).
3. Take the best value of the user's roles (`OK` > `C` > `X`). A Buyer+Seller gets the best of both.
   * `X` → deny immediately. **ABAC is not evaluated.**
   * `OK` → allowed (then guard policies, see 5).
   * `C` → evaluate every ABAC policy listed for this action.
4. ABAC: if **any** policy says Deny → deny (**deny overrides**). Allowed only if **all** say Permit. Otherwise → DEFAULT-DENY.
5. Guards (currently **SOD1**) run even for `OK` actions: an admin cannot suspend or reactivate their own account.
6. Any exception → deny (**FAIL-CLOSED**).
7. Every decision is logged with the policy that decided it.

| Policy | Rule | Example deny |
|---|---|---|
| P1 Ownership | Buyers: only their orders. Sellers: only their products and orders for their products | Bob opens Alice's order URL → 403, log says `policy: P1` |
| P2 Seller verification | Only Verified sellers publish | Uma (Unverified) clicks Publish → 403 `P2` |
| P3 No self-dealing | Cannot buy own products | Hadi buys his Hybrid Mug → 403 `P3` |
| P4 Order state | Action allowed only from the right state | Confirm delivery on a Paid order → 403 `P4` |
| SOD1 | Admin cannot act on own account | Admin suspends himself → 403 `SOD1` |

**Where do attributes come from?** `subject_from_user` reads the user from the DB (roles, verification, status). The decorator's `load=` function loads the order/product **from the DB by ID**. The request only says *which* object; its owner and status always come from the DB.

**How do we guarantee every route is checked?** Three layers: (1) each view has `@policy_required`; (2) at start-up `enforce_every_route` lists every URL and **refuses to start** if one has no policy; (3) a `before_request` hook denies any request to a view without a policy. Even public pages (`catalog.browse`, `auth.login`) and static files (`static.asset`) go through the engine.

**Changing permissions without code:** edit `policy_config.yaml` and restart. The test `test_matrix_change_needs_no_code_change` proves it. A broken file (e.g. `C` with no policy) stops the app from starting — fail closed.

## 5. Each business rule — the attack and our defence

| Rule | Attack someone will try | What happens | Where |
|---|---|---|---|
| Server-side calculation | Burp: add `price=0.01`, `total=0` | Ignored; total from DB; `security.alert` logged | `checkout.py::build_quote`, `web/routes.py::_reject_tampering` |
| Valid inputs | `quantity=-1`, `0`, `1.5`, `1e3`, `99999` | Rejected (digits only, 1..stock) | `checkout.py::_positive_int` |
| Money handling | Use rounding to pay less | Integer cents + half-up | `money.py` |
| Atomic checkout | Two tabs buy the last item at once | Exactly one succeeds | `checkout.py` + `extensions.py` |
| Declined payment | Hope stock/coupon are consumed anyway | Savepoint rollback | `checkout.py` |
| No double charge | Replay the checkout request | Same order returned, one payment | idempotency key |
| One charge per order | Reuse a charge ID | Unique constraint + check | `models.py`, `checkout.py` |
| Payment verification | Fake "Approved" answer, changed amount, old answer | Rejected → Failed + alert | `gateway_client.py` |
| Browser never confirms payment | Look for a `/paid` endpoint | Does not exist | — |
| Workflow | Confirm delivery before shipping; ship twice | P4 + atomic `UPDATE … WHERE status=…` | `orders.py` |
| Rate limits | Brute-force password or coupon codes | HTTP 429 | `ratelimit.py` |
| Coupons | Reuse, expired, future, exhausted, guessing | Generic "cannot be applied" | `coupons.py` |

## 6. Gateway security (the "search for it" part)

* **HMAC-SHA256** = a hash mixed with a secret key. Only someone with the key can produce it. Changing one byte of the body breaks it.
* We sign `timestamp.METHOD.path.sha256(body)` for requests and `timestamp.sha256(body)` for responses.
* **Two keys**, one per direction → a request signature can never be replayed as a response.
* **Timestamp** within 5 minutes → an old captured answer cannot be replayed.
* `hmac.compare_digest` → constant-time compare, no timing attack.
* **Idempotency**: the gateway stores each key; same key → same charge; same key + different amount → 409.
* The marketplace also checks the **content**: amount equals the server total, currency USD, same idempotency key and merchant.
* The gateway has **no published port**: it is on an internal Docker network.
* This is the same pattern as Stripe (signed timestamp + body, 5 min tolerance, Idempotency-Key). In production: add mutual TLS and key rotation.

## 7. Demo script (about 10 minutes)

1. `docker compose up --build` — show the three services start (secrets-init exits, gateway healthy, marketplace up).
2. Browser: log in as **Alice** (`buyer@marketplace.lb` / `Buyer1-Pass-2026`), add Olive Oil ×2, coupon `WELCOME10`, *Check coupon* → 22.50, pay with `TEST-APPROVE` → **Paid**.
3. Same with `TEST-DECLINE` → **Failed**; show stock did not change.
4. Log in as **Vera** (seller) → *Sales* → mark shipped with `TRK-123456`. Back as Alice → *Confirm delivery* → **Delivered**.
5. Swagger UI (`/api/docs`): log in as admin with the default password → try `GET /api/admin/users` → 403 "must change". Call `POST /api/admin/credentials` → now it works. Verify Uma (`seller.unverified`).
6. Finance: create a coupon; show `GET /api/finance/payments`. Show admin gets 403 on both.
7. Run the attack session: `python scripts/attack_demo.py` → **35/35 PASS**.
8. Show logs: `docker compose exec marketplace tail -n 30 /data/logs/audit.log` — point at an `authz.decision` with `"policy": "P1"` and a `payment.charge`.
9. Show `policy_config.yaml` and say: "the matrix is data, not code".
10. `cd marketplace && python -m pytest -q` → 86 passed.

## 8. Interview questions you should be ready for

**Q: Where is authorization decided?**
In `app/security/policy.py` (`PolicyEngine.decide`). Routes only call it through `@policy_required` in `authz.py`.

**Q: How do you know no route skips it?**
`enforce_every_route` checks all routes at start-up and the app crashes if one is missing. There is also a `before_request` safety net and a test that lists all routes.

**Q: What is the difference between OK and C?**
OK = the role is enough. C = the role is needed, and then every ABAC policy for that action must permit.

**Q: What happens when RBAC says X?**
Denied immediately, ABAC is not evaluated (test `test_rbac_x_denies_and_skips_abac` checks `evaluated == []`).

**Q: Explain deny-overrides with an example.**
Bob confirms delivery of Alice's Shipped order: P4 permits (state is Shipped) but P1 denies (not his order) → denied by P1.

**Q: What does fail closed mean in your code?**
`decide()` wraps everything in `try/except` and returns a deny with policy `FAIL-CLOSED`. A malformed config file also stops the app.

**Q: Where do the attributes come from?**
User from the DB via the session id or token. Resource from the DB by ID. Nothing from the request body is used as an attribute.

**Q: How does suspension end sessions immediately?**
The session stores `user_id:session_version`. Suspending bumps `session_version` and deletes API tokens. The user loader compares versions on every request.

**Q: Why integer cents?**
Floats cannot represent 0.10 exactly; sums drift. Integers are exact. Percentage uses `Decimal` with `ROUND_HALF_UP`.

**Q: 15% of 9.99?**
1.4985 → rounds half up to 1.50 → total 8.49 (test `test_percentage_rounds_half_up`).

**Q: How do you stop two people buying the last item?**
Conditional `UPDATE ... WHERE stock >= q` and check the row count, inside a `BEGIN IMMEDIATE` transaction.

**Q: Why not check stock with a SELECT first?**
Time-of-check/time-of-use: between the SELECT and the UPDATE another request can buy it. The conditional UPDATE checks and changes in one atomic step.

**Q: What if the payment is declined?**
We roll back to the savepoint, so stock and coupon are unchanged, then record a Failed order and a Declined payment.

**Q: How does idempotency work?**
The checkout page has a UUID. The order table has `UNIQUE(buyer_id, idempotency_key)` and stores a fingerprint of the request. Same key + same fingerprint → return the existing order. Same key + different fingerprint → 409. The gateway key is derived from it, so the gateway also returns the same charge.

**Q: How do you secure marketplace ↔ gateway?**
HMAC-SHA256 both ways with two keys, signed timestamp (5 min), constant-time compare, idempotency, content checks, internal network. Production: mTLS.

**Q: Could the browser fake a successful payment?**
No. There is no endpoint for it. The order becomes Paid only inside `checkout()` after the signed gateway answer is verified.

**Q: How is CSRF handled?**
Web forms: Flask-WTF token + SameSite=Lax cookie. API: only Bearer tokens; cookies are ignored, so a malicious site cannot use the victim's cookie.

**Q: How are passwords stored?**
Argon2id via `argon2-cffi`. Login uses a dummy hash for unknown emails so the timing is similar.

**Q: How do you stop coupon brute force?**
Coupon check is rate-limited per user (10/min) and every failure returns the same message, so there is no oracle.

**Q: Why only count failed logins in the rate limit?**
So many legitimate users behind one IP (the evaluators) are not blocked, while guessing is still stopped (5 failures/min per email, 20/min per IP, plus a 5 min lockout).

**Q: How does the default admin flow work?**
`must_change_credentials = True` in the seed. The engine denies every action except `admin.change_credentials` (policy SYS-FIRST-LOGIN). The change requires a new email and a new password and revokes old tokens.

**Q: Separation of duties?**
`User.add_role` refuses to mix Admin/Finance with Buyer/Seller. No endpoint changes roles. SOD1 stops an admin from suspending themselves. Admin cannot create coupons or see payments (matrix X).

**Q: Why UUIDs for orders?**
Sequential IDs are easy to guess. P1 already blocks access, UUIDs add defence in depth.

**Q: What would you improve for production?**
HTTPS + Secure cookies, PostgreSQL, Redis for rate limits, mTLS to the gateway, MFA for staff, key rotation.

**Q: Why SQLite?**
Simple and each service has its own file. `BEGIN IMMEDIATE` makes checkouts strictly serial. The code also works on PostgreSQL because the conditional updates do not depend on SQLite.

## 9. Running things

```bash
docker compose up --build            # start
docker compose logs -f marketplace   # live logs
docker compose down -v               # stop and delete all data (fresh seed next time)
```

Without Docker (for development):

```bash
pip install -r marketplace/requirements.txt
export MARKETPLACE_SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export GATEWAY_REQUEST_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
export GATEWAY_RESPONSE_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
export GATEWAY_DB_PATH=./gw.db DATABASE_URL=sqlite:///$(pwd)/m.db LOG_DIR=./logs GATEWAY_URL=http://127.0.0.1:6000
(cd gateway && gunicorn -b 127.0.0.1:6000 "gateway_app:create_app()" &)
cd marketplace && python seed.py && gunicorn -b 127.0.0.1:5000 --threads 8 wsgi:app
```

On Windows PowerShell use `$env:NAME="value"` instead of `export`, or just use Docker.
