# Multi-Vendor Marketplace Security Report

American University of Beirut / EECE 503M

1 December 2026

Kevin Antoun, Tara El Khoury, Sara Salameh, Joseph Awaida, Marc Mdawar, Joseph Ghanem

### Executive summary

A buyer’s checkout links three decisions. The marketplace determines whether the buyer can purchase the items, sets the total from its own catalog, and verifies that the gateway approved that exact payment instruction. The marketplace saves the instruction and reservations before contacting the gateway, so it can recover an interrupted checkout without creating a second charge.

The model follows staff identity, private records, money and stock, and service availability through the application. It applies STRIDE to the data flows and explains the controls, the conditions those controls depend on, and the signals an operator can watch.

## Scope and assets

This model covers the Docker Compose course deployment, including the Flask marketplace, its browser and staff API surfaces, the payment simulator, the databases, rate-limit storage, provisioning, and audit output. The deployment serves the marketplace over HTTPS on loopback by default. The gateway and Redis each use an internal network.

### Assumptions that affect the risk assessment

- The course deployment handles synthetic payments at classroom scale. Account information and shipping addresses are treated as private even when used during the demo.
- The operator controls Docker, trusted hostnames, certificate trust, mounted volumes, deployment configuration, and the system clock. Browsers trust the installation’s browser authority. The marketplace trusts a separate authority for the gateway.
- The browser, its cart, and client submissions are untrusted. An authenticated user can act within their own role and can send requests outside the normal browser workflow.
- The model stops at the host and its operator. Host compromise, image and dependency provenance, and real card processing require their own assessment. Shared access changes the assumptions about network exposure, retention, and expected load.

### What the system protects

| Asset | Security objective |
|---|---|
| Credentials, sessions and keys | Keep passwords, bearer tokens and signing material confidential. Revoke access promptly when an account changes. |
| Customer and seller records | Keep account data, addresses, drafts and order history accessible only to authorized parties. |
| Prices, stock and coupons | Preserve database prices, valid discounts, inventory and redemption limits under concurrent use. |
| Charges and order states | Tie every Paid order to one authenticated approval. Preserve the link through recovery and fulfillment. |
| Audit records and service capacity | Attribute important actions to their actors and keep the catalog, sign-in and checkout usable during expected load. |

## Data-flow diagram

<!-- pdf: dfd-key -->

**Key.** Rectangles show external entities, rounded boxes show processes or external services, and cylinders show data stores. Solid arrows show data flows. Dashed outlines mark trust boundaries.

<!-- pdf: dfd -->

```mermaid
flowchart LR
    browser["Browser"]
    staff["Staff API client"]
    operator["Deployment operator"]
    subgraph B1["B1 Marketplace application"]
        market("1.0 Web API and policy")
        commerce("2.0 Commerce and recovery")
        market -->|Authorized actions| commerce
    end
    subgraph B2["B2 Private payments network"]
        gateway("Payment gateway simulator")
    end
    subgraph B3["B3 Rate limit network"]
        redis[("Redis counters")]
    end
    subgraph B4A["B4 Marketplace data volume"]
        marketdb[("Marketplace SQLite")]
    end
    subgraph B4B["B4 Gateway data volume"]
        gatewaydb[("Gateway SQLite")]
    end
    subgraph B5["B5 Provisioning and credentials"]
        provision("Offline initializer and seed job")
        keys[("Secret and bootstrap volumes")]
    end
    subgraph B6["B6 Operator audit storage"]
        logs[("Local and Docker audit logs")]
    end
    browser -->|F1 HTTPS| market
    market -->|F1 HTML and quotes| browser
    staff -->|F2 HTTPS| market
    market -->|F2 JSON| staff
    commerce -->|F3 Signed HTTPS charge| gateway
    gateway -->|F3 Signed HTTPS receipt| commerce
    market -->|F4 Rate limit operations| redis
    market -->|F5 Identity and policy attributes| marketdb
    commerce -->|F5 Orders and reservations| marketdb
    gateway -->|F6 Charge ledger| gatewaydb
    operator -->|F7 Deployment settings| provision
    provision -->|F7 Keys and bootstrap accounts| keys
    keys -->|F7 Bootstrap credentials| provision
    provision -->|F7 Account provisioning| marketdb
    keys -->|F7 Read only key mount| market
    keys -->|F7 Read only key mount| gateway
    market -->|F8 Audit events| logs
    commerce -->|F8 Order and payment events| logs
    gateway -->|F8 Charge events| logs
    style B1 stroke-dasharray: 4 3
    style B2 stroke-dasharray: 4 3
    style B3 stroke-dasharray: 4 3
    style B4A stroke-dasharray: 4 3
    style B4B stroke-dasharray: 4 3
    style B5 stroke-dasharray: 4 3
    style B6 stroke-dasharray: 4 3
```

The gateway is an external service from the marketplace’s perspective. It runs as a separate simulator on a private Docker network and owns its charge ledger.

## Flows and trust boundaries

Each boundary describes what can cross and which side is responsible for validating it. The flow identifiers match the diagram and STRIDE register.

| Flow and boundary | Data crossing and protection |
|---|---|
| F1 · B1 Clients | HTTPS forms, HTML and quote responses. Browsers use a Secure, HttpOnly, SameSite session cookie. State-changing web forms require a CSRF token, and HTTPS form checks use the same-origin referrer. |
| F2 · B1 Clients | HTTPS JSON and bearer tokens. API actions resolve the token digest and current account from storage. Staff documentation and its assets require a staff browser session. |
| F3 · B2 Payments | Charge instructions and receipts travel over verified HTTPS on the internal payments network. Separate HMAC keys authenticate each direction. Freshness, receipt fields, the instruction fingerprint and charge uniqueness are checked separately. |
| F4 · B3 Rate limiting | The marketplace updates expiring counters over Redis’s private Docker network. Isolation from other containers and the host-published listener is the network access control for the counter service. |
| F5 · B4 Marketplace data | SQLite stores accounts, orders, reservations and transactional audit entries. WAL allows readers during writes. Transactions, foreign keys and database constraints guard state and money invariants. |
| F6 · B4 Gateway data | The gateway keeps its own durable ledger, keyed by charge ID and idempotency key. The gateway compares each matching request with the recorded instruction fingerprint. |
| F7 · B5 Provisioning | The offline initializer writes distinct TLS and signing material. The seed job uses a separate bootstrap volume, and service-specific file permissions restrict access to the read-only runtime secret mount. |
| F8 · B6 Evidence | Services emit structured events. The marketplace rotates its local audit file and commits selected events with business changes. Docker keeps a separate, bounded log stream under host control. |

Evidence anchors: [Docker isolation and mounts](docker-compose.yml#L125), [Flask security setup](marketplace/app/__init__.py#L20), [gateway receipt verification](marketplace/app/gateway_client.py#L84), [database transaction settings](marketplace/app/extensions.py#L22).

## Actors and entry points

### Who can act at each boundary

- Visitors can browse, register and attempt sign-in. Signed-in buyers and sellers can vary request timing and content, and may hold both customer roles.
- Admin and Finance have separate powers. A compromised staff credential carries the access granted to that role.
- A foothold on a private network still leaves payment signatures in place. Network membership, volume mounts and policy changes are under operator or equivalent host control.

### Where requests and data enter

| Entry point | Boundary and validation |
|---|---|
| Catalog, product detail, search and static assets | B1. Public catalog queries filter to published products of active sellers. Search binds parameters. The browser policy governs scripts, framing and content types. |
| Registration, sign-in, logout and passwords | B1. Browser forms and JSON API routes have separate credential handling. Sign-in budgets are shared across the two entry points. |
| Checkout, quote, pending payments and orders | B1. Buyer identity, ownership and request bounds govern these routes. The server determines order totals and consumes a verified gateway decision. |
| Seller application, listings and fulfillment | B1. Seller verification, ownership and the current order state constrain actions. |
| Admin, finance and Swagger | B1. Staff API routes require bearer authentication and the correct role. Swagger and its assets use the staff browser session. |
| Gateway charge endpoint and health probe | B2. The charge endpoint requires a fresh HMAC and validates the schema and merchant. The internal health probe uses verified HTTPS and returns service status. |
| Recovery, credentials, storage and logs | B4–B6. The recovery worker reads durable attempts. The start-up jobs and mounts are operator controlled. Business data and audit output remain separate from public routes. |

The [OpenAPI route inventory](marketplace/openapi.yaml) covers browser and API routes, including the gateway endpoint and health probe. Checkout settles through the signed gateway exchange.

## Identity and authorization

The policy reads roles and resource attributes from current stored records. It checks the role matrix before applying rules that depend on ownership, verification or state. A buyer who is also a seller receives the higher role permission for a given action, and every required condition must still permit it. Unknown actions and failed policy evaluation are denied. Startup checks that marketplace routes have known policy actions.

### Sign-in and account lifecycle

Each installation generates its own initial credentials. The provisioning job replaces recognized legacy demo passwords and revokes their existing sessions. The initial Admin must replace both email and password before privileged actions. Passwords use Argon2id. Browser sessions and API tokens expire after two hours, and suspension or password changes revoke current access. Browser logout revokes the current server-side session. API logout revokes the current token.

### Where the role decision becomes specific

| Rule | What it protects |
|---|---|
| P1 · Ownership | Buyers view their own orders. Sellers edit their own products and ship orders for their own shop. Collection views scope queries to the owner. Pending payment lookup is also scoped to the current buyer. |
| P2 · Seller verification | Sellers may create drafts. Publishing requires the stored Verified status. |
| P3 · Self-dealing | A buyer cannot purchase their own product. The policy and checkout service both use stored seller IDs, and the order constraint keeps buyer and seller distinct. |
| P4 · Order state | A seller can ship a Paid order. Its buyer can confirm delivery after it becomes Shipped. The database update checks the previous state and the owner. |
| SOD1 · Staff separation | Admin verifies sellers and manages account status. Finance manages coupons and reviews payments. The Admin cannot suspend or reactivate their own account. |

Evidence anchors: [policy matrix and rules](marketplace/app/security/policy_config.yaml#L21), [policy enforcement](marketplace/app/security/authz.py#L91), [account lifecycle](marketplace/app/services/accounts.py#L71).

## Checkout and payment recovery

The browser sends product choices, quantities, an address, an optional coupon and one of two simulator labels. The marketplace caps the cart before loading products for the policy and sets every price from stored data. Amounts are integer cents. Percentage discounts round half up, and a coupon cannot discount more than the subtotal.

| Stage | Integrity rule |
|---|---|
| Reserve | A short transaction saves the payment instruction and reserves stock and any coupon. Conditional updates check stock, publication status, revision and remaining coupon capacity. A unique redemption record enforces one use per buyer. |
| Request | The marketplace releases its write transaction before calling the gateway. The request HMAC covers the timestamp, method, path and body digest. The gateway authenticates the caller, validates the fields, and records one charge per key. |
| Verify | The marketplace validates the gateway’s TLS identity and the receipt’s HMAC and timestamp. It compares the merchant, idempotency key, amount, currency and the fingerprint of the original instruction, including the simulator label. |
| Settle | A verified approval with an unused charge ID keeps the reservation and creates a Paid order. A verified decline releases the reservation and records a Failed order. An uncertain reply leaves the buyer’s payment pending. |
| Recover | The worker resends the same saved instruction and key. The gateway returns the stored decision for a matching request. The order, payment, reservation disposition and audit entries settle together in the marketplace database. |

### Fulfillment

Pending payments are visible to the submitting buyer. A Paid order can move to Shipped when its seller enters tracking information. Its buyer can then confirm delivery. Failed orders are terminal.

Evidence anchors: [checkout and recovery](marketplace/app/services/checkout.py#L281), [gateway ledger](gateway/gateway_app.py#L60), [receipt checks](marketplace/app/gateway_client.py#L84), [fulfillment transitions](marketplace/app/services/orders.py#L18).

## STRIDE · Spoofing and tampering

STRIDE asks what could happen if a control failed or an attacker crossed a trust boundary. Each scenario describes the attempted action, the defense in this repository and what determines the remaining risk. The ratings use the course deployment assumptions.

### TM-001 · Spoofing / Staff impersonation

**Scenario (F1–F2, F7).** A visitor tries to take over a staff account using a reused password or stolen session material. Admin access could change account status or seller verification. Finance access could expose payment records or create coupons.

**Defense.** Initial passwords are unique, the Admin has a first-login guard, and Argon2id, shared failed-attempt limits, short lockout and revocation protect sign-in. HTTPS and bounded sessions reduce credential exposure. **Residual: Low likelihood, High impact.** Taking over staff still requires usable credentials or session material.

### TM-002 · Spoofing and tampering / False payment decision

**Scenario (F3).** A party that can interfere with payment traffic tries to substitute an approval, reuse a stale receipt or reuse a real receipt for a different instruction. A false Paid order could trigger fulfillment.

**Defense.** Verified TLS, separate HMAC keys and timestamp checks establish the payment channel and message integrity. The receipt also binds the exact instruction, and the marketplace rejects repeated charge IDs. **Residual: Low likelihood, High impact.** Trusted keys, valid certificates and consistent clocks are necessary for these controls.

### TM-003 · Tampering / Prices, coupons and inventory

**Scenario (F1, F5).** A buyer tries to influence the amount due or competes for the last item or coupon redemption. An incorrect decision could produce an underpayment or oversell.

**Defense.** The server calculates the quote from database records. It bounds inputs, caps discounts and reserves stock and coupons conditionally, with a unique coupon redemption per buyer. **Residual: Low likelihood, High impact.** These guarantees rely on the reservation transaction and database constraints remaining intact.

### TM-004 · Tampering / Duplicate or unmatched payment

**Scenario (F1, F3, F5–F6).** A buyer repeats checkout, or the marketplace loses a reply after the gateway records a charge. The same intent could otherwise produce two charges or an unlinked charge.

**Defense.** The stored instruction and buyer-scoped key survive restart. Gateway retries return the original decision. The marketplace rejects a changed request using the same key and links one charge ID to one order. **Residual: Low likelihood, High impact.** Recovery depends on keeping both ledgers and restoring connectivity between them.

## STRIDE · Repudiation and disclosure

### TM-005 · Repudiation / Disputed staff action or order transition

**Scenario (F5, F8).** A user disputes a payment, shipment or staff change after the fact. Without correlated evidence, an operator could struggle to establish who acted and what changed.

**Defense.** JSON events carry actor, action, decision and correlation identifiers where available. Selected payment, fulfillment and staff events are saved with the business transaction. Docker’s host-managed stream gives the operator a separate copy. **Residual: Low likelihood, Medium impact.** Investigations depend on keeping relevant records through the expected review window.

### TM-012 · Repudiation / Misleading or sensitive log content

**Scenario (F1–F2, F8).** Someone tries to make user-controlled request data resemble an audit event, obscure attribution or place sensitive values in an audit trail.

**Defense.** Logs use structured records, normalized text fields and server-generated request IDs. Request paths use route patterns. Business events name the actor and relevant order or charge without recording passwords, bearer tokens or signing keys. **Residual: Low likelihood, Medium impact.** New event fields need the same handling and redaction discipline.

### TM-006 · Information disclosure / Cross-account records

**Scenario (F1–F2, F5).** A buyer or seller asks the marketplace for someone else’s order, address, draft or pending payment. An unauthorized disclosure could expose private commerce data.

**Defense.** Ownership rules, owner-scoped queries, UUID order IDs and published-only catalog filtering limit access. Staff payment listings require the Finance role and paginate older results. TLS protects data in transit, and sensitive pages use a no-store cache policy. **Residual: Low likelihood, High impact.** New lookup and collection routes must preserve owner and role scoping.

### TM-007 · Information disclosure / Volume and key access

**Scenario (F7, B4–B5).** A party with access to service files or backups targets accounts, private records or keys. Access to a signing key could enable impersonation of its role in the protocol.

**Defense.** Separate volumes, non-root services, read-only runtime secret mounts and scoped file permissions limit service access. Passwords and bearer tokens are stored as digests, and coordinated rotation replaces signing keys. **Residual: Low likelihood, High impact.** Host, backup and volume protection remain operator responsibilities.

## STRIDE · Availability and privilege

### TM-008 · Denial of service / Exhausting sign-in or checkout

**Scenario (F1–F2, F4–F5).** A visitor concentrates requests on expensive sign-in or registration, or a buyer repeatedly requests quotes and checkout. High load can exhaust application threads or increase SQLite write contention.

**Defense.** Shared sign-in quotas, bounded login hash concurrency, body and cart size limits, and per-user quote and checkout budgets limit work. Read transactions use WAL without reserving a write lock. Long database waits return a retryable response. **Residual: Medium likelihood, Medium impact.** Simultaneous load can still degrade a single-host deployment.

### TM-011 · Denial of service / Dependency interruption

**Scenario (F3–F4, F6).** A gateway or Redis outage interrupts checkout or a rate-limited operation. Pending payments may keep stock reserved until the gateway responds.

**Defense.** Private networks isolate both dependencies. The gateway call has timeouts and runs outside the marketplace write transaction. Durable reservations support recovery, while Redis persists shared counters and has conservative client timeouts. **Residual: Medium likelihood, Medium impact.** Sustained dependency downtime delays confirmations and limits affected operations.

### TM-009 · Elevation of privilege / Role or workflow bypass

**Scenario (F1–F2, F5, F7).** A buyer, seller or staff member attempts to act outside their role, publish before verification or move an order to a state they do not control.

**Defense.** Registration assigns Buyer, staff roles are separate, and central policy checks ownership, verification and state. Policy errors fail closed. Fulfillment changes recheck owner and prior state in the database. **Residual: Low likelihood, High impact.** Correct action mapping and protected policy configuration are essential.

### TM-010 · Tampering and disclosure / Browser or query injection

**Scenario (F1–F2, F5).** A client sends untrusted text that could be interpreted as code or a query, or another site attempts a browser action using an existing session. Successful execution could change account data or disclose records.

**Defense.** Templates escape text, cart scripts use text nodes, and the content policy restricts scripts and framing. Browser writes require CSRF validation. API identity uses explicit bearer credentials, and catalog queries bind data values. **Residual: Low likelihood, High impact.** New templates, query builders and write routes must maintain the same protections.

## Risk assessment and operations

The ratings describe the hardened course deployment. Likelihood is Low when an attack needs privileged access, credential theft or failure of a specific control. Medium covers plausible workload or dependency events. High describes an attack reachable through normal use with few barriers. Impact is High for unauthorized staff control, incorrect payments or disclosure of sensitive records. Medium covers temporary disruption or weaker attribution. Low covers a localized effect on public information or convenience.

| Likelihood / impact | Low impact | Medium impact | High impact |
|---|---|---|---|
| Low likelihood | Low | Low | Medium |
| Medium likelihood | Low | Medium | High |
| High likelihood | Medium | High | Critical |

### What matters most in operation

| Priority | Scenarios and actions |
|---|---|
| Medium · Identity, integrity and privacy | TM-001–004, TM-006–007, TM-009–010. Review unexpected staff logins, ownership denials, gateway rejections and mismatched charge IDs. Rotate signing keys as a coordinated change. |
| Medium · Service availability | TM-008 and TM-011. Track rate-limited requests, database busy responses, dependency health and the age of pending payments. Recover against the original ledger and preserve the original payment keys. |
| Low · Evidence handling | TM-005 and TM-012. Keep the host log stream available and preserve event and business record linkage through the review window. |

Public exposure, higher traffic, real payment processing or a change in who controls the host calls for a fresh rating. For a shared deployment, use operator-managed encryption for storage and backups, arrange durable audit retention, and assess stronger staff authentication. The Compose configuration provides the local HTTPS deployment. These deployment controls depend on the host and its operator.

## Control traceability

The source paths below show where each control is implemented. The threat IDs link the controls to their scenarios.

| Control area | Threats and implementation |
|---|---|
| Staff bootstrap and credential lifecycle | TM-001, TM-007. [Secret initializer](scripts/make_secrets.py#L80), [account seed and upgrade](marketplace/seed.py#L95), [sign-in and revocation](marketplace/app/services/accounts.py#L71). |
| Role and ownership checks | TM-006, TM-009. [Role matrix](marketplace/app/security/policy_config.yaml#L21), [policy decisions](marketplace/app/security/policy.py#L146), [route guard](marketplace/app/security/authz.py#L91), [owner-scoped web routes](marketplace/app/web/routes.py#L228). |
| Trustworthy prices and stock | TM-003, TM-004. [Quote and reservations](marketplace/app/services/checkout.py#L167), [coupon eligibility](marketplace/app/services/coupons.py#L35), [order constraints](marketplace/app/models.py#L186). |
| Payment authenticity and recovery | TM-002, TM-004, TM-011. [Gateway signature and ledger](gateway/gateway_app.py#L60), [receipt validation](marketplace/app/gateway_client.py#L84), [recovery worker](marketplace/wsgi.py#L10). |
| Browser and request handling | TM-006, TM-008, TM-010. [Security headers and CSRF](marketplace/app/__init__.py#L84), [request and rate limits](marketplace/app/config.py#L57), [catalog query isolation](marketplace/app/services/products.py#L82), [cart rendering](marketplace/app/static/cart.js). |
| Evidence and deployment | TM-005, TM-007, TM-011, TM-012. [Audit recording](marketplace/app/audit.py#L68), [fulfillment updates](marketplace/app/services/orders.py#L18), [service isolation and log retention](docker-compose.yml#L4), [host operations](README.md). |

### Modeling references

Microsoft’s Threat Modeling Tool uses STRIDE to classify threats against system components and their data flows. The model also draws on Stripe’s published patterns for signed timestamps and retrying a request with an idempotency key.

- [Microsoft Learn · Threat Modeling Tool threats](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [Stripe · Receive Stripe events in your webhook endpoint](https://docs.stripe.com/webhooks)
- [Stripe · Idempotent requests](https://docs.stripe.com/api/idempotent_requests)
