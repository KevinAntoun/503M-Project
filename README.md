# Multi-Vendor Marketplace — EECE 503M Software Security Project

A Flask marketplace where sellers list products and buyers pay with test cards and coupons.
It has two services, each with its own database:

| Service | What it does | Port |
|---|---|---|
| `marketplace` | Web UI (Buyers, Sellers), JSON API (Admin, Finance Officer), central policy module | `5000` (published) |
| `gateway` | Payment Gateway Simulator (`POST /v1/charges`), HMAC-signed requests and responses | `6000` (internal Docker network only) |

## Start everything (one command)

```bash
docker compose up --build
```

* Marketplace: <http://localhost:5000>
* Swagger UI (every endpoint): <http://localhost:5000/api/docs>, available after staff web login
* Logs: `docker compose logs -f marketplace` or `docker compose exec marketplace tail -f /data/logs/audit.log`

On first start, a one-shot `secrets-init` container creates random secrets (Flask key + the two gateway HMAC
keys) on a private volume. The seed script runs automatically. Nothing secret is stored in the repository.

Compose binds to loopback for the local demo. For an alternate deployment, configure
`MARKETPLACE_BIND_HOST` and `MARKETPLACE_TRUSTED_HOSTS` explicitly and complete staff credential setup
before making the instance reachable. When serving over HTTPS, also set `MARKETPLACE_COOKIE_SECURE=1`.

Reset to a clean state: `docker compose down -v` then `docker compose up --build`.

## Seeded accounts

| Role | Email | Password | Notes |
|---|---|---|---|
| Admin (default) | `admin@marketplace.lb` | `Admin-Default-2026` | Must change email **and** password first (`POST /api/admin/credentials`) |
| Finance Officer | `finance1@marketplace.lb` | `Finance1-Pass-2026` | |
| Finance Officer | `finance2@marketplace.lb` | `Finance2-Pass-2026` | |
| Buyer | `buyer@marketplace.lb` | `Buyer1-Pass-2026` | Alice |
| Buyer | `buyer2@marketplace.lb` | `Buyer2-Pass-2026` | Bob |
| Buyer + Seller (Verified) | `seller.verified@marketplace.lb` | `Seller1-Pass-2026` | Store "Cedar Goods" |
| Buyer + Seller (Unverified) | `seller.unverified@marketplace.lb` | `Seller2-Pass-2026` | Store "New Shop" — drafts only |
| Buyer + Seller (Verified) | `hybrid@marketplace.lb` | `Hybrid1-Pass-2026` | Owns "Hybrid Mug" — for the P3 self-dealing test |

## Seeded products

| Product | Seller | Price | Stock | Status | Used to show |
|---|---|---|---|---|---|
| Olive Oil 1L | Cedar Goods | 12.50 | 50 | Published | normal checkout |
| Zaatar Mix 250g | Cedar Goods | 4.99 | 100 | Published | discount cap |
| Last Copy Book | Cedar Goods | 20.00 | **1** | Published | race on the last item |
| Rounding Test Item | Cedar Goods | 3.33 | 500 | Published | half-up rounding |
| Secret Draft Item | Cedar Goods | 9.99 | 10 | Draft | drafts invisible / not buyable |
| Unverified Draft | New Shop | 15.00 | 5 | Draft | P2 (cannot publish) |
| Hybrid Mug | Hybrid Store | 8.00 | 20 | Published | P3 (no self-dealing) |

## Seeded coupons

| Code | Type | Value | Max uses | Validity | Used to show |
|---|---|---|---|---|---|
| `WELCOME10` | percentage | 10% | 1000 | valid now | normal coupon, once per buyer |
| `SAVE5` | fixed | $5.00 | 100 | valid now | fixed discount |
| `SINGLEUSE` | percentage | 15% | **1** | valid now | single use across all buyers, race on last use |
| `EXPIRED20` | percentage | 20% | 100 | ended 30 days ago | expired |
| `FUTURE10` | percentage | 10% | 100 | starts in 30 days | not yet valid |
| `BIGFIXED` | fixed | $1000.00 | 50 | valid now | discount never exceeds the order total |

Test cards: `TEST-APPROVE` (approved) and `TEST-DECLINE` (declined).

## How to use

**Buyer / Seller (web):** open <http://localhost:5000>, log in, add products to the cart, check out.
Sellers use *My products* and *Sales*. A buyer becomes a seller with *Become a seller*.

**Admin / Finance (API):** open Swagger UI and sign in with the staff web account to load the docs.
In Swagger, call `POST /api/auth/login`, copy `token`, and click **Authorize**. Other API clients can
call the login endpoint directly.

* First admin login: `POST /api/admin/credentials` with `current_password`, `new_email`, `new_password`.
* Verify a seller: `GET /api/admin/users?seller_status=Unverified`, then `POST /api/admin/sellers/{id}/verify`.
* Suspend / reactivate: `POST /api/admin/users/{id}/suspend` and `/reactivate`.
* Coupons: `POST /api/finance/coupons`, `GET /api/finance/coupons`. Payments: `GET /api/finance/payments`.
  Follow the `Link` header with `rel="next"` to retrieve older payments.

## Tests

```bash
pip install -r marketplace/requirements.txt
cd marketplace && python -m pytest -q      # policy engine, business logic, and web security
cd ../gateway && python -m pytest -q       # signatures, idempotency, and validation
```

Live attack session against a running system (registers fresh users, safe to repeat):

```bash
python scripts/attack_demo.py --base http://localhost:5000
```

Note: on its first run the script performs the admin first-login step and sets the admin to
`sara.admin@marketplace.lb` / `New-Admin-Pass-2026` (change with `--admin-email` / `--admin-password`).

## Project layout

```
docker-compose.yml          one-command start (secrets-init, gateway, marketplace)
scripts/make_secrets.py     creates random secrets on first start
scripts/attack_demo.py      live attack session (35 checks)
gateway/                    Payment Gateway Simulator (own SQLite DB)
marketplace/
  app/security/policy_config.yaml   RBAC matrix + ABAC assignment + state machine (editable, no code change)
  app/security/policy.py            central policy engine (P1-P4, SOD1, default deny, deny overrides, fail closed)
  app/security/authz.py             @policy_required decorator + "every route must have a policy" check
  app/services/checkout.py          server-side pricing, atomic checkout, idempotency
  app/gateway_client.py             signed charge request + verification of the signed answer
  app/services/                     accounts, coupons, orders, products
  app/web/ app/api/                 routes (thin: validation + call to a service)
  openapi.yaml                      Swagger documentation of every endpoint
  seed.py                           seed data (above)
  tests/                            automated tests
THREAT_MODEL.md             security document: threat model with traceability to code and tests
STUDY_GUIDE.md              how everything works, demo script, interview questions
CONTRIBUTIONS.md            team member contributions
```
