# Team member contributions

> Fill in the names. The split below follows the code structure, so each person can point to the files
> they own. Every member must still be able to explain any part of the code (the interview can ask anyone).

| Member | Area | Main files |
|---|---|---|
| Kevin Antoun | Central policy module (RBAC matrix, ABAC P1–P4, SOD1, default deny / deny overrides / fail closed), authorization tests | `app/security/policy.py`, `policy_config.yaml`, `authz.py`, `tests/test_policy_engine.py` |
| Tara El Khoury | Checkout and payment integrity (server-side pricing, atomic reservation, idempotency, gateway verification) | `app/services/checkout.py`, `app/gateway_client.py`, `app/money.py`, `tests/test_payment_integrity.py` |
| Sara Salameh | Payment Gateway Simulator, HMAC signing, Docker Compose and secrets | `gateway/`, `docker-compose.yml`, `scripts/make_secrets.py`, Dockerfiles |
| Joseph Awaida | Authentication and accounts (Argon2, sessions, tokens, lockout, suspension, default admin), Admin API | `app/services/accounts.py`, `app/api/routes.py` (auth/admin), `tests/test_access_control.py` |
| Marc Mdawar | Coupons, orders state machine, Finance API, logging, rate limiting | `app/services/coupons.py`, `app/services/orders.py`, `app/audit.py`, `app/security/ratelimit.py`, `tests/test_business_logic.py` |
| Joseph Ghanem | Web frontend (Buyer/Seller), OpenAPI documentation, seed script, threat model document, attack script | `app/web/`, `templates/`, `static/`, `openapi.yaml`, `seed.py`, `THREAT_MODEL.md`, `scripts/attack_demo.py` |

AI tools were used to help write code and documentation; the team reviewed, tested and is responsible for all of it.
