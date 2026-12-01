# Security Document — Threat Model with Traceability

**EECE 503M Software Security — Multi-Vendor Marketplace**

Method: data-flow diagram with trust boundaries, then **STRIDE** per element
(Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege).
Every threat is traced to the requirement it protects, the code that mitigates it, and the automated test that proves it.

---

## 1. System overview

| Element | Description |
|---|---|
| Browser (Visitor, Buyer, Seller) | Server-rendered HTML pages, session cookie, CSRF token on every form |
| API client (Admin, Finance Officer) | Swagger UI / Postman, `Authorization: Bearer <token>` |
| Marketplace app (Flask) | Routes → central policy module → services → SQLite DB |
| Policy module | `policy_config.yaml` (RBAC matrix, ABAC assignment, state machine) + `policy.py` engine |
| Marketplace DB | Users, roles, products, coupons, orders, payments, tokens (integer cents) |
| Payment Gateway Simulator | Separate Flask service, own SQLite DB, `POST /v1/charges` |
| Secrets volume | Random keys created on first start; marketplace key readable by marketplace only |
| Audit log | JSON lines on stdout and `/data/logs/audit.log` |

## 2. Data-flow diagram and trust boundaries

```mermaid
flowchart LR
  subgraph TB1["TB1 - Internet (untrusted)"]
    V[Visitor / Buyer / Seller<br/>browser]
    A[Admin / Finance<br/>API client]
  end
  subgraph TB2["TB2 - Marketplace container"]
    R[Routes<br/>web + API]
    P[Central policy module<br/>RBAC + ABAC]
    S[Services<br/>checkout, coupons, orders]
    L[(Audit log)]
    DB[(Marketplace DB)]
  end
  subgraph TB3["TB3 - Internal payments network"]
    G[Payment Gateway<br/>Simulator]
    GDB[(Gateway DB)]
  end
  K[(Secrets volume)]

  V -- "HTML forms + session cookie + CSRF" --> R
  A -- "JSON + Bearer token" --> R
  R --> P
  P -- "attributes read from DB" --> DB
  R --> S
  S --> DB
  S -- "signed charge request (HMAC)" --> G
  G -- "signed response (HMAC)" --> S
  G --> GDB
  R --> L
  P --> L
  K -. "read-only" .-> S
  K -. "read-only (shared keys only)" .-> G
```

| Boundary | What crosses it | Main controls |
|---|---|---|
| **TB1** Internet → marketplace | every user request | authentication, central authorization, input validation, CSRF, rate limits, security headers |
| **TB2** marketplace → gateway | charge requests / responses | HMAC signatures (two keys), timestamp window, idempotency, amount/currency check, internal-only network |
| **TB3** app → secrets/DB | keys, data | random secrets on a private volume, separate file permissions per service, non-root, read-only containers |

## 3. Assets

| Asset | Why it matters |
|---|---|
| Money flow (order totals, discounts, charges) | Paying less, paying zero, double charges |
| Order state | Getting goods without a valid payment, skipping steps |
| Stock and coupon usage counters | Overselling, coupon abuse |
| Accounts, roles, seller verification | Privilege escalation, fraud |
| Credentials, sessions, API tokens | Account takeover |
| Gateway HMAC secrets | Forging "Approved" payments |
| Audit log | Accountability, investigation |

## 4. Attackers considered

* **Anonymous visitor** — tries to reach protected functions, brute force logins, inject.
* **Malicious buyer** — tampers with checkout requests (Burp), replays requests, races, reads other orders.
* **Malicious seller** (verified or not) — edits others' products, publishes without verification, buys own items.
* **Curious/abusive staff** — Admin trying Finance actions or the reverse; admin acting on themselves.
* **Network attacker / fake gateway** — forges or replays payment responses.

---

## 5. Threats, mitigations and traceability

Legend — **Code** paths are relative to `marketplace/` unless they start with `gateway/`.
**Tests** are in `marketplace/tests/` (or `gateway/tests/`). Every row is also exercised live by `scripts/attack_demo.py`.

### 5.1 Spoofing

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| S1 | Password guessing / credential stuffing | Argon2id hashes; failed logins rate-limited per IP (20/min) and per email (5/min); 5 failures lock the account 5 min | `app/services/accounts.py::authenticate`, `app/security/ratelimit.py`, `app/web/routes.py::login`, `app/api/routes.py::api_login` | `test_web_security.py::test_login_is_rate_limited`, `::test_account_lockout_after_repeated_failures` |
| S2 | User enumeration through login errors or timing | Same message and status for unknown user and wrong password; dummy Argon2 check for unknown users | `accounts.py::authenticate` (`_DUMMY_HASH`) | `test_login_errors_do_not_reveal_accounts` |
| S3 | Default admin credentials reused | `must_change_credentials`; policy **SYS-FIRST-LOGIN** denies everything except changing email + password; old tokens revoked | `app/security/policy.py::_decide`, `policy_config.yaml: first_login_allowed`, `accounts.py::admin_change_default_credentials` | `test_policy_engine.py::test_default_admin_must_change_credentials_first`, `test_access_control.py::test_default_admin_blocked_until_credentials_changed` |
| S4 | Session fixation / theft | Session cleared on login; cookie `HttpOnly`, `SameSite=Lax`, `Secure` when HTTPS (`COOKIE_SECURE=1`); Flask-Login `session_protection="strong"`; 2 h lifetime | `app/web/routes.py::login`, `app/config.py`, `app/__init__.py` | `test_web_security.py::test_security_headers` |
| S5 | Suspended user keeps using an open session / token | Session id contains `session_version`; suspension bumps it and deletes tokens; checked on **every** request (`user_loader`, `load_bearer_user`) and by **SYS-ACTIVE** | `app/models.py::User.get_id`, `app/__init__.py::load_user`, `app/security/authz.py::load_bearer_user`, `accounts.py::suspend_user` | `test_access_control.py::test_suspension_kills_existing_sessions_immediately`, `test_policy_engine.py::test_suspended_user_denied_everything` |
| S6 | Fake gateway answers "Approved" | Response signed with HMAC-SHA256 (gateway **response** key), verified with `hmac.compare_digest` before trusting any field | `app/gateway_client.py::verify_response`, `gateway/gateway_app.py::signed_json` | `test_payment_integrity.py::test_forged_signature_is_rejected`, `::test_missing_signature_is_rejected` |
| S7 | Someone other than the marketplace calls the gateway | Requests signed with a different HMAC key (**request** key) over timestamp, method, path and body hash; gateway only on an internal Docker network; merchant ID checked | `gateway/gateway_app.py::charge`, `gateway/signing.py`, `docker-compose.yml (payments: internal)` | `gateway/tests/test_gateway.py::test_bad_signature_rejected` |
| S8 | Open redirect after login (phishing) | `next` accepted only as a local path | `app/web/routes.py::_safe_next` | `test_no_open_redirect_after_login` |

### 5.2 Tampering (business logic and payment integrity)

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| T1 | Buyer changes price / total / discount / status in the checkout request | Client sends only product IDs, quantities, address, coupon code, card label, idempotency key. Everything else is calculated from the DB; extra fields are ignored and logged as `security.alert` | `app/services/checkout.py::build_quote`, `app/web/routes.py::_reject_tampering` | `test_business_logic.py::test_client_price_and_total_fields_are_ignored`, `::test_quote_shows_server_total` |
| T2 | Negative, zero, fractional, huge or non-numeric quantities | Digits-only parsing, `1 ≤ qty ≤ min(stock, 1000)`, max 20 lines, no duplicate lines; DB `CHECK (quantity > 0)` | `checkout.py::_positive_int`, `::parse_items`, `models.py::OrderItem` | `test_invalid_quantities_rejected`, `test_duplicate_lines_and_multi_seller_rejected` |
| T3 | Negative amounts anywhere (prices, coupons) | Strict regex parsing to integer cents; DB `CHECK` constraints on every amount (`price_cents > 0`, `total = subtotal - discount`, `discount <= subtotal` …) | `app/money.py`, `models.py` constraints, `coupons.py::create_coupon` | `test_negative_price_rejected_for_products`, `test_access_control.py::test_coupon_creation_validation` |
| T4 | Rounding tricks with floats | Integer cents everywhere; percentage discount uses `Decimal` with `ROUND_HALF_UP` | `app/money.py::percent_of` | `test_percentage_rounds_half_up` (9.99 × 15 % = 1.4985 → 1.50) |
| T5 | Discount larger than the order (negative total) | Discount capped at the subtotal; DB constraint | `coupons.py::discount_for`, `models.py::Order` | `test_discount_never_exceeds_total` |
| T6 | Reusing a coupon (same buyer) | `UNIQUE(coupon_id, buyer_id)` on `coupon_redemption`, checked in quote and enforced in the transaction | `models.py::CouponRedemption`, `checkout.py::checkout` | `test_coupon_once_per_buyer` |
| T7 | Using an expired / not-yet-valid / exhausted coupon; guessing codes | Validity and usage checked in the quote **and** again in the conditional `UPDATE`; one generic error message; coupon check rate-limited | `coupons.py::find_usable_coupon`, `checkout.py::checkout` | `test_expired_and_future_coupons_rejected`, `test_coupon_max_uses_across_buyers`, `test_web_security.py::test_coupon_check_is_rate_limited` |
| T8 | Two checkouts buy the last item / use the coupon's last use (race condition) | Transaction starts with `BEGIN IMMEDIATE` (one writer at a time) **and** conditional updates: `UPDATE product SET stock = stock - q WHERE stock >= q`, `UPDATE coupon … WHERE used_count < max_uses`; row count must be 1 | `app/extensions.py` (SQLite hooks), `checkout.py::checkout` | `test_two_buyers_race_for_the_last_item`, `test_two_buyers_race_for_last_coupon_use` (and 5 parallel buyers in `attack_demo.py`) |
| T9 | Stock or coupon consumed although payment was declined | Reservations done inside a `SAVEPOINT`; rolled back unless the gateway approves; Failed order recorded after the rollback | `checkout.py::checkout` | `test_declined_payment_changes_nothing` |
| T10 | Double charge (double click, refresh, replay in Burp) | Idempotency key (UUID per checkout page) unique per buyer; same key + same request → same order, no new charge; same key + different request → 409; deterministic gateway idempotency key; gateway stores keys and rejects mismatched reuse | `checkout.py::checkout`, `models.py (uq_order_idempotency)`, `gateway/gateway_app.py` | `test_same_idempotency_key_charges_once`, `test_same_idempotency_key_parallel`, `test_idempotency_key_reuse_with_other_cart_rejected`, `gateway/tests::test_idempotency_key_reuse_with_other_amount_conflicts` |
| T11 | One charge ID used for several orders | `UNIQUE(charge_id)` on orders and payments + explicit check before marking Paid | `checkout.py::_charge_id_already_used`, `models.py` | `test_charge_id_attached_to_one_order_only` |
| T12 | Gateway answer for a different amount / currency / request | Response fields must equal what the server sent: amount = server total, currency = USD, same idempotency key and merchant | `gateway_client.py::verify_response` | `test_amount_mismatch_is_rejected`, `test_currency_mismatch_is_rejected`, `test_idempotency_key_mismatch_is_rejected` |
| T13 | Replaying an old genuine gateway response | Signed timestamp, 5-minute tolerance, both directions | `gateway_client.py`, `gateway/signing.py::timestamp_is_fresh` | `test_replayed_old_response_is_rejected`, `gateway/tests::test_stale_timestamp_rejected` |
| T14 | Browser tells the server "payment succeeded" | No such endpoint exists. Only the server ↔ gateway exchange can create a Paid order | `checkout.py` (only place that sets `Paid`) | `test_browser_cannot_mark_order_paid` |
| T15 | Skipping or repeating workflow steps by calling endpoints directly | State machine in config; **P4** checks the current state; the `UPDATE … WHERE status = <old>` re-checks it atomically | `policy_config.yaml: state_machine`, `policy.py::p4_order_state`, `services/orders.py::_transition` | `test_order_workflow_cannot_skip_or_repeat`, `test_failed_order_cannot_be_shipped`, `test_policy_engine.py::test_p4_*` |
| T16 | CSRF: another site makes the browser submit a checkout | Flask-WTF CSRF token on every web POST; `SameSite=Lax`; API accepts Bearer tokens only (cookies ignored) | `app/__init__.py (csrf.exempt(api_bp))`, `authz.py::get_current_actor`, templates | `test_csrf_token_required_on_web_forms`, `test_api_ignores_session_cookie` |
| T17 | SQL injection | SQLAlchemy ORM with bound parameters only; LIKE wildcards escaped in search | `services/products.py::search_published` | `test_sql_injection_in_search_is_harmless` |
| T18 | Stored / reflected XSS | Jinja2 auto-escaping; cart script uses `textContent` only; strict CSP (`script-src 'self'`, no inline scripts) | `templates/`, `static/cart.js`, `app/__init__.py::_register_security_headers` | `test_stored_xss_is_escaped`, `test_security_headers` |
| T19 | Client-supplied attributes used in access decisions (e.g. `seller_id=…`) | Subject attributes from the DB user / server session; resource attributes from the DB object loaded by ID | `policy.py::subject_from_user`, `::resource_from`, `authz.py::policy_required` | `test_p3_user_cannot_buy_own_product`, `test_registration_creates_buyer_only` |

### 5.3 Repudiation

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| R1 | User denies an action / no trace of an attack | JSON audit log: logins and failures, **every** authorization decision with the deciding policy, every payment and order transition, all admin and finance operations, security alerts | `app/audit.py`, calls in `authz.py`, `checkout.py`, `orders.py`, `accounts.py`, `coupons.py` | `test_web_security.py::test_required_events_are_logged` |
| R2 | Log forging (newlines in input) or secrets in logs | Control characters stripped; values truncated; passwords/tokens never logged | `audit.py::_clean` | `test_required_events_are_logged` (checks password absent) |

### 5.4 Information disclosure

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| I1 | Reading another buyer's order (IDOR) | **P1** ownership; random UUID order IDs | `policy.py::p1_ownership`, `models.py::Order.public_id` | `test_buyer_cannot_view_another_buyers_order`, `test_policy_engine.py::test_p1_*` |
| I2 | Draft products visible or buyable | Catalog, product page and API return Published only; checkout rejects non-Published | `products.py::search_published`, `::get_published_or_404`, `checkout.py::build_quote` | `test_draft_product_not_visible_or_buyable` |
| I3 | Password database leak | Argon2id (memory-hard), automatic rehash | `accounts.py` | `test_passwords_are_hashed_with_argon2` |
| I4 | Secrets in the repository / shared between services | Random secrets generated on first start into a private volume; per-service file permissions (gateway cannot read the Flask key); passed as `*_FILE` | `scripts/make_secrets.py`, `docker-compose.yml`, `app/config.py` | manual: `docker compose exec gateway cat /run/mvm-secrets/marketplace/secret_key` → permission denied |
| I5 | Stack traces / internal errors shown to users | Generic error handlers; no debug mode in production server (gunicorn) | `app/__init__.py::_register_error_handlers` | covered by all negative tests (clean JSON/HTML errors) |
| I6 | API tokens stolen from the DB | Only SHA-256 of tokens is stored; 2 h expiry; revoked on logout, password change, suspension | `models.py::ApiToken`, `accounts.py::issue_api_token` | `test_default_admin_blocked_until_credentials_changed` (old token dies) |
| I7 | Clickjacking | `X-Frame-Options: DENY`, `frame-ancestors 'none'` | `app/__init__.py` | `test_security_headers` |

### 5.5 Denial of service

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| D1 | Brute force of logins / coupon codes, checkout flooding, mass registration | Flask-Limiter on login, coupon check (10/min per user), checkout (20/min per user), registration (10/min per IP) | `app/security/ratelimit.py`, routes | `test_login_is_rate_limited`, `test_coupon_check_is_rate_limited` |
| D2 | Huge requests | `MAX_CONTENT_LENGTH = 64 KB`; field length limits; max 20 cart lines | `config.py`, `checkout.py` | — |
| D3 | Account lockout abused against a victim | Lockout is short (5 min) and only counts failures; admin can reactivate | `accounts.py` | `test_account_lockout_after_repeated_failures` |

### 5.6 Elevation of privilege (access control)

| ID | Threat | Mitigation | Code | Test |
|---|---|---|---|---|
| E1 | A route without an authorization check | Every view has `@policy_required`; the app **refuses to start** if a route has no policy; `before_request` also denies unregistered routes | `authz.py::enforce_every_route` | `test_access_control.py::test_every_route_goes_through_the_policy_module` |
| E2 | Vertical escalation (buyer → finance/admin APIs; admin creating coupons; finance verifying sellers) | RBAC matrix: `X` denies without evaluating ABAC | `policy_config.yaml: matrix`, `policy.py` | `test_policy_engine.py::test_rbac_*`, `test_access_control.py::test_finance_and_admin_rbac` |
| E3 | Seller edits / unpublishes / ships for another seller | **P1** ownership | `policy.py::p1_ownership` | `test_seller_cannot_edit_another_sellers_product`, `test_seller_cannot_ship_another_sellers_order` |
| E4 | Unverified seller publishes | **P2** on create-as-Published and on publish | `policy.py::p2_seller_verification` | `test_unverified_seller_drafts_only_until_verified`, `test_policy_engine.py::test_p2_*` |
| E5 | Self-dealing (buying own products to fake sales or farm coupons) | **P3** with seller IDs read from the DB; also re-checked in the service; DB `CHECK (buyer_id <> seller_id)` | `policy.py::p3_no_self_dealing`, `checkout.py::build_quote` | `test_p3_user_cannot_buy_own_product`, `test_policy_engine.py::test_p3_*` |
| E6 | Mass assignment at registration (`roles=["admin"]`) | Registration always creates a Buyer; staff accounts only from the seed script | `accounts.py::register_buyer` | `test_registration_creates_buyer_only` |
| E7 | Separation-of-duties violations | Admin/Finance cannot hold Buyer/Seller roles (`User.add_role`); staff cannot apply as seller (matrix); **SOD1**: admin cannot suspend/reactivate themselves; no role-change endpoint exists | `models.py::User.add_role`, `policy.py::sod1_not_self` | `test_staff_roles_cannot_be_buyer_or_seller`, `test_admin_cannot_suspend_self` |
| E8 | Policy engine error grants access | Any exception → **FAIL-CLOSED** deny; unknown action → DEFAULT-DENY; malformed config → app does not start | `policy.py::decide`, `::_validate` | `test_fail_closed_on_policy_error`, `test_default_deny_unknown_action`, `test_invalid_config_refuses_to_load` |
| E9 | Conflicting policies | Deny overrides: any DENY wins; all listed policies must PERMIT | `policy.py::_decide` | `test_deny_overrides_when_one_policy_denies`, `test_default_deny_when_no_policy_permits` |
| E10 | Container breakout impact | Non-root users (uid 10001 / 10002), read-only root FS, `no-new-privileges`, gateway not published to the host | `Dockerfile`s, `docker-compose.yml` | manual |

---

## 6. Requirement → control traceability

| Project requirement | Control (threat IDs) | Main code | Tests |
|---|---|---|---|
| Server-side calculation | T1 | `checkout.py::build_quote` | `test_client_price_and_total_fields_are_ignored` |
| Valid inputs (positive qty ≤ stock, no negative amounts) | T2, T3 | `checkout.py::parse_items`, `money.py` | `test_invalid_quantities_rejected`, `test_negative_price_rejected_for_products` |
| Money as integer cents, half-up rounding | T4, T5 | `money.py`, `models.py` | `test_percentage_rounds_half_up`, `test_discount_never_exceeds_total` |
| Atomic checkout, no double sale / coupon use | T8, T9 | `checkout.py::checkout`, `extensions.py` | race tests, `test_declined_payment_changes_nothing` |
| No double charging, one order per charge ID | T10, T11 | `checkout.py`, gateway | idempotency tests, `test_charge_id_attached_to_one_order_only` |
| Payment verification (signature, amount, currency) | S6, T12, T13, T14 | `gateway_client.py` | `test_payment_integrity.py` |
| Workflow / state machine | T15 | `orders.py`, `policy.py::p4_order_state` | `test_order_workflow_cannot_skip_or_repeat` |
| Rate limits on login, coupon validation, checkout | S1, D1 | `ratelimit.py` | `test_login_is_rate_limited`, `test_coupon_check_is_rate_limited` |
| RBAC check first, X denies without ABAC | E2 | `policy.py::_decide` | `test_rbac_x_denies_and_skips_abac` |
| ABAC P1–P4 | I1, E3, E4, E5, T15 | `policy.py` | `test_policy_engine.py` (allow + deny for each) |
| Default deny, deny overrides, fail closed | E8, E9 | `policy.py` | `test_default_deny_*`, `test_deny_overrides_*`, `test_fail_closed_on_policy_error` |
| Attributes from DB / session only | T19 | `policy.py::subject_from_user`, `resource_from` | `test_p3_user_cannot_buy_own_product` |
| One central module, every route (incl. public) | E1 | `authz.py` | `test_every_route_goes_through_the_policy_module` |
| Matrix and policy assignment in config | E2 | `policy_config.yaml` | `test_matrix_change_needs_no_code_change` |
| Default admin must change email + password | S3 | `policy.py (SYS-FIRST-LOGIN)` | `test_default_admin_blocked_until_credentials_changed` |
| Suspension ends sessions immediately | S5 | `session_version` | `test_suspension_kills_existing_sessions_immediately` |
| Separation of duties | E7 | `User.add_role`, `SOD1` | `test_staff_roles_cannot_be_buyer_or_seller`, `test_admin_cannot_suspend_self` |
| Logging of logins, authz decisions, payments, state changes, admin ops | R1 | `audit.py` | `test_required_events_are_logged` |
| OpenAPI for every endpoint | — | `openapi.yaml` | `test_openapi_documents_every_endpoint` |

## 7. Securing the marketplace ↔ gateway channel (design choice)

We followed the pattern used by real payment providers:

1. **Message authentication with HMAC-SHA256 and a signed timestamp.** Stripe signs `"{timestamp}.{body}"` with a shared secret and
   its libraries reject messages older than 5 minutes; the OWASP Webhook Security Cheat Sheet recommends an authenticated timestamp with a tolerance window
   against replay. We sign **both directions** with **two different keys**, so a captured request signature can never be used as a response
   signature, and we compare signatures in constant time.
2. **Idempotency keys.** Stripe saves the result of the first request for a given idempotency key and returns it for retries, so the
   customer is charged only once; a key reused with different parameters is a conflict (409). Our gateway does the same, and also stores a
   fingerprint of the request to detect a key reused with a different amount.
3. **Never trust the browser.** The browser never sees the gateway. The server computes the amount, sends it, and checks that the signed
   answer repeats the same amount, currency, merchant and idempotency key before an order becomes Paid.
4. **Network isolation.** The gateway is on an internal Docker network with no published port.

**In production** we would add TLS (mutual TLS between the two services), key rotation (accept two keys during rotation), and asymmetric
signatures (e.g. Ed25519) so the marketplace only holds the gateway's public key.

References: Stripe API docs — Idempotent requests (docs.stripe.com/api/idempotent_requests); Stripe engineering blog — "Designing robust and
predictable APIs with idempotency"; Stripe docs — Webhooks, signature verification and replay protection (docs.stripe.com/webhooks);
OWASP Webhook Security Cheat Sheet (cheatsheetseries.owasp.org).

## 8. Assumptions and residual risks

| Item | Status / what we would do in production |
|---|---|
| HTTP, not HTTPS, in the local demo | Put a TLS reverse proxy in front, set `COOKIE_SECURE=1` (enables `Secure` cookies and HSTS) |
| SQLite (single writer) | Fine for the project and makes checkouts strictly serial. In production use PostgreSQL; the conditional `UPDATE`s already work there |
| Rate-limit counters in memory (one gunicorn worker) | Reset on restart; use Redis storage for several workers/servers |
| Seeded demo passwords are in the README | Required by the brief; the admin must change on first login; change the others before any real use |
| No MFA, no email verification | Out of scope; would be added for Admin and Finance first |
| Gateway timeouts / network failures | Out of scope (per the brief); a failed call is recorded as a Failed order and nothing is reserved |
| Test card labels instead of real card data | No PCI data is stored; card label is not persisted in the marketplace |
