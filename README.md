# Multi-Vendor Marketplace — EECE 503M Software Security Project

A Flask marketplace where sellers list products and buyers pay with test cards and coupons.
It has two services, each with its own database:

| Service | What it does | Port |
|---|---|---|
| `marketplace` | Web UI (Buyers, Sellers), JSON API (Admin, Finance Officer), central policy module | `5000` (published) |
| `gateway` | Payment Gateway Simulator (`POST /v1/charges`), HMAC-signed requests and responses | `6000` (internal Docker network only) |

## Start the local demo

```bash
docker compose up --build -d
docker compose cp marketplace:/run/mvm-secrets/marketplace/browser-ca.crt ./marketplace-browser-ca.crt
```

Trust the exported certificate authority in the browser profile used for the demo.
API clients can use it directly with their certificate authority option.

```bash
curl --cacert marketplace-browser-ca.crt https://localhost:5000/api/products
```

* Marketplace <https://localhost:5000>
* Staff API documentation <https://localhost:5000/api/docs>
* Audit stream `docker compose logs -f marketplace`

Compose binds to loopback by default. Configure `MARKETPLACE_BIND_HOST` and
`MARKETPLACE_TRUSTED_HOSTS` before changing where the instance is reachable.
List the exact DNS names or IP addresses clients will use in the trusted hosts setting.
Each one is included in the browser certificate.
For a dedicated HTTPS hostname, configure `MARKETPLACE_HSTS_MAX_AGE` in
seconds when the deployment is ready to enforce HTTPS across that hostname.

## Demo accounts

Each installation generates unique credentials in a bootstrap volume accessible to
the provisioning job. Run this command in a private terminal to retrieve them.

```bash
docker compose run --rm --no-deps --entrypoint cat marketplace-init /run/mvm-bootstrap/credentials.json
```

| Role | Initial email | Notes |
|---|---|---|
| Admin | `admin@marketplace.lb` | Replace email and password through `POST /api/admin/credentials` before privileged actions |
| Finance Officer | `finance1@marketplace.lb`, `finance2@marketplace.lb` | Set individual passwords through `POST /api/auth/password` |
| Buyer | `buyer@marketplace.lb`, `buyer2@marketplace.lb` | Alice and Bob |
| Buyer + Seller (Verified) | `seller.verified@marketplace.lb` | Cedar Goods |
| Buyer + Seller (Unverified) | `seller.unverified@marketplace.lb` | New Shop, drafts only |
| Buyer + Seller (Verified) | `hybrid@marketplace.lb` | Hybrid Store |

When upgrading an existing demo, the provisioning job replaces legacy public
passwords and revokes their sessions. An Admin who already changed their email
keeps that address. Use the generated Admin password if the upgrade replaced it.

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

**Buyer / Seller (web):** open <https://localhost:5000>, log in, add products to the cart, check out.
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

## Security operations

* The gateway uses a separate TLS authority trusted by the marketplace and
  authenticates charges and receipts with separate signing keys. Each signed
  receipt includes a fingerprint of the original payment instruction. Upgrade
  both services together so the marketplace can verify this receipt field.
  The payment and rate-limit networks are private to their respective services.
* A checkout that is still awaiting confirmation appears under **My orders**.
  The marketplace retries the stored payment instruction and uses the original
  gateway key until it receives a verified decision.
* Docker keeps a bounded copy of the audit stream outside the application
  container. The application also rotates its local audit file and records
  payment, fulfillment and staff changes with the database transaction.
* For a shared installation, place Docker's storage on an encrypted host
  filesystem or provide encrypted backing storage for the database, secret and
  bootstrap volumes. Configure host-side log forwarding to storage controlled
  by the audit operator when retention must extend beyond the local log copies.

Rotate the Flask and gateway signing keys together during a maintenance window.
This invalidates browser cookies and preserves the payment and order databases.

```bash
docker compose stop marketplace gateway
docker compose run --rm --no-deps secrets-init --rotate-signing-keys
docker compose up -d
```

The initializer renews the TLS server certificates under the installation's
existing certificate authorities. Keep access to the signing and bootstrap
volumes restricted to deployment operators.

## Project layout

```
docker-compose.yml          local HTTPS deployment and isolated service networks
scripts/make_secrets.py     provisions credentials, signing keys and TLS certificates
gateway/                    Payment Gateway Simulator (own SQLite DB)
marketplace/
  app/security/policy_config.yaml   RBAC matrix + ABAC assignment + state machine (editable, no code change)
  app/security/policy.py            central policy engine (P1-P4, SOD1, default deny, deny overrides, fail closed)
  app/security/authz.py             @policy_required decorator + "every route must have a policy" check
  app/services/checkout.py          server-side pricing, durable reservations, payment recovery
  app/gateway_client.py             signed charge request + verification of the signed answer
  app/services/                     accounts, coupons, orders, products
  app/web/ app/api/                 routes (thin: validation + call to a service)
  openapi.yaml                      Swagger documentation of every endpoint
  seed.py                           seed data (above)
  tests/                            automated tests
Marketplace Security Report.pdf  data-flow diagram, STRIDE register and security assessment
THREAT_MODEL.md             editable threat model and implementation references
STUDY_GUIDE.md              coursework notes and walkthrough
CONTRIBUTIONS.md            team member contributions
```
