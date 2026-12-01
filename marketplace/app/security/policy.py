"""Central policy module (RBAC + ABAC). Every authorization decision in the
application is made here and nowhere else.

Order of evaluation for one request:
  0. Unknown action                      -> deny  (DEFAULT-DENY)
  1. System checks: suspended account,
     admin who has not changed the
     default credentials yet              -> deny  (SYS-ACTIVE / SYS-FIRST-LOGIN)
  2. RBAC: best value over user's roles
        X  -> deny  (RBAC)               ABAC is NOT evaluated
        OK -> go to 4
        C  -> go to 3
  3. ABAC: evaluate every policy listed for the action.
        any policy DENY       -> deny  (deny overrides)
        all policies PERMIT   -> allow
        otherwise             -> deny  (DEFAULT-DENY)
  4. Guard policies (separation of duties) -> any DENY -> deny
  5. Any exception anywhere                -> deny  (FAIL-CLOSED)

Attributes always come from the database / server session. The caller passes
database objects; this module reads the attributes from them.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

import yaml

PERMIT = "Permit"
DENY = "Deny"
NOT_APPLICABLE = "NotApplicable"
VALID_VALUES = {"OK", "X", "C"}
RANK = {"X": 0, "C": 1, "OK": 2}


@dataclass(frozen=True)
class Subject:
    user_id: int | None
    roles: frozenset[str]
    seller_verification: str | None = None
    status: str = "active"
    must_change_credentials: bool = False

    @property
    def is_anonymous(self) -> bool:
        return self.user_id is None


ANONYMOUS = Subject(user_id=None, roles=frozenset({"anonymous"}))


@dataclass(frozen=True)
class Resource:
    """Attributes of the thing being accessed, read from the DB."""
    kind: str  # order | product | products | user | collection
    buyer_id: int | None = None
    seller_id: int | None = None
    status: str | None = None
    user_id: int | None = None  # for kind == user (admin operations)
    seller_ids: tuple[int, ...] = ()  # for kind == products (checkout)


COLLECTION = Resource(kind="collection")


@dataclass
class Decision:
    allowed: bool
    action: str
    policy: str
    reason: str
    evaluated: list[str] = field(default_factory=list)


class PolicyConfigError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# ABAC policies. Each returns (PERMIT | DENY | NOT_APPLICABLE, reason).
# ---------------------------------------------------------------------------

def p1_ownership(subject: Subject, resource: Resource | None, rule: dict, ctx: dict, engine: "PolicyEngine"):
    owner = rule.get("owner")
    if owner not in ("buyer", "seller"):
        raise PolicyConfigError("P1 needs owner: buyer|seller")
    if resource is None:
        return DENY, "no resource to check ownership against"
    if resource.kind == "collection":
        # Listing endpoints: the service layer filters by subject.user_id,
        # so the user only ever sees their own items.
        return PERMIT, f"collection scoped to {owner}={subject.user_id}"
    owner_id = resource.buyer_id if owner == "buyer" else resource.seller_id
    if owner_id is not None and owner_id == subject.user_id:
        return PERMIT, f"user is the {owner} of the {resource.kind}"
    return DENY, f"user is not the {owner} of the {resource.kind}"


def p2_seller_verification(subject: Subject, resource, rule, ctx, engine):
    target = ctx.get("target_status")
    if target not in ("Draft", "Published"):
        return DENY, "unknown target product status"
    if target == "Draft":
        return PERMIT, "drafts allowed for any seller"
    if subject.seller_verification == "Verified":
        return PERMIT, "seller is Verified"
    return DENY, "only Verified sellers can publish"


def p3_no_self_dealing(subject: Subject, resource: Resource | None, rule, ctx, engine):
    if resource is None or resource.kind != "products":
        return DENY, "checkout without product list"
    if subject.user_id in resource.seller_ids:
        return DENY, "user cannot buy their own products"
    return PERMIT, "no product belongs to the buyer"


def p4_order_state(subject: Subject, resource: Resource | None, rule, ctx, engine):
    if resource is None or resource.kind != "order":
        return DENY, "no order to check"
    allowed_from = engine.allowed_from_states(ctx["action"])
    if resource.status in allowed_from:
        return PERMIT, f"transition allowed from {resource.status}"
    return DENY, f"action not allowed when order is {resource.status}"


def sod1_not_self(subject: Subject, resource: Resource | None, rule, ctx, engine):
    if resource is None or resource.kind != "user":
        return DENY, "no target account"
    if resource.user_id == subject.user_id:
        return DENY, "admin cannot suspend/reactivate their own account"
    return PERMIT, "target is another account"


POLICIES: dict[str, Callable] = {
    "P1": p1_ownership,
    "P2": p2_seller_verification,
    "P3": p3_no_self_dealing,
    "P4": p4_order_state,
    "SOD1": sod1_not_self,
}


class PolicyEngine:
    def __init__(self, config_path: str | None = None):
        path = config_path or os.path.join(os.path.dirname(__file__), "policy_config.yaml")
        with open(path, encoding="utf-8") as fh:
            self.config = yaml.safe_load(fh)
        self._validate()

    # --- configuration -----------------------------------------------------
    def _validate(self):
        cfg = self.config
        if not isinstance(cfg, dict):
            raise PolicyConfigError("policy config must be a mapping")
        roles = set(cfg.get("roles", []))
        matrix = cfg.get("matrix", {})
        abac = cfg.get("abac", {}) or {}
        guards = cfg.get("guards", {}) or {}
        for action, row in matrix.items():
            if set(row) != roles:
                raise PolicyConfigError(f"{action}: matrix row must list exactly the roles {sorted(roles)}")
            if not set(row.values()) <= VALID_VALUES:
                raise PolicyConfigError(f"{action}: values must be OK, X or C")
            if "C" in row.values() and not abac.get(action, {}).get("policies"):
                raise PolicyConfigError(f"{action}: marked C but has no ABAC policies")
        for action, rule in abac.items():
            if action not in matrix:
                raise PolicyConfigError(f"abac entry for unknown action {action}")
            for name in rule.get("policies", []):
                if name not in POLICIES:
                    raise PolicyConfigError(f"{action}: unknown policy {name}")
        for action, names in guards.items():
            if action not in matrix or any(n not in POLICIES for n in names):
                raise PolicyConfigError(f"bad guard entry {action}")
        states = cfg.get("state_machine", {}).get("transitions", [])
        if not states:
            raise PolicyConfigError("state machine has no transitions")

    @property
    def actions(self) -> set[str]:
        return set(self.config["matrix"])

    def allowed_from_states(self, action: str) -> set[str]:
        return {t["from"] for t in self.config["state_machine"]["transitions"] if t["trigger"] == action}

    def next_state(self, action: str, current: str) -> str | None:
        for t in self.config["state_machine"]["transitions"]:
            if t["trigger"] == action and t["from"] == current:
                return t["to"]
        return None

    # --- decision ----------------------------------------------------------
    def precheck(self, action: str, subject: Subject) -> Decision | None:
        """Deny subjects that cannot use the action before reading its resource."""
        try:
            access = self._access_level(action, subject)
            return access if isinstance(access, Decision) else None
        except Exception as exc:
            return Decision(False, action, "FAIL-CLOSED", f"policy evaluation error: {type(exc).__name__}")

    def decide(self, action: str, subject: Subject, resource: Resource | None = None,
               context: dict | None = None, *, resource_missing: bool = False) -> Decision:
        try:
            return self._decide(action, subject, resource, dict(context or {}), resource_missing)
        except Exception as exc:
            return Decision(False, action, "FAIL-CLOSED", f"policy evaluation error: {type(exc).__name__}")

    def _access_level(self, action: str, subject: Subject) -> str | Decision:
        matrix = self.config["matrix"]
        if action not in matrix:
            return Decision(False, action, "DEFAULT-DENY", "unknown action")

        if not subject.is_anonymous:
            if subject.status != "active":
                return Decision(False, action, "SYS-ACTIVE", "account suspended")
            if subject.must_change_credentials and action not in self.config.get("first_login_allowed", []):
                return Decision(False, action, "SYS-FIRST-LOGIN", "default admin must change email and password first")

        row = matrix[action]
        values = [row.get(role, "X") for role in subject.roles]
        best = max(values, key=lambda v: RANK[v]) if values else "X"
        if best == "X":
            return Decision(False, action, "RBAC", f"no role of {sorted(subject.roles)} has {action}")
        return best

    def _decide(self, action, subject, resource, ctx, resource_missing) -> Decision:
        access = self._access_level(action, subject)
        if isinstance(access, Decision):
            return access
        if resource_missing:
            rule = self.config.get("abac", {}).get(action, {})
            if access == "C" and "P1" in rule.get("policies", []):
                return Decision(False, action, "P1", "no resource to check ownership against")
            return Decision(False, action, "RESOURCE-NOT-FOUND", "resource does not exist")
        evaluated: list[str] = []
        ctx["action"] = action
        if access == "C":
            rule = self.config["abac"][action]
            results = []
            for name in rule["policies"]:
                effect, reason = POLICIES[name](subject, resource, rule, ctx, self)
                evaluated.append(f"{name}={effect}")
                results.append((name, effect, reason))
            denies = [r for r in results if r[1] == DENY]
            if denies:  # deny overrides
                name, _, reason = denies[0]
                return Decision(False, action, name, reason, evaluated)
            if not results or any(r[1] != PERMIT for r in results):
                return Decision(False, action, "DEFAULT-DENY", "no policy permitted the request", evaluated)
            permitted_by = "+".join(r[0] for r in results)
        else:
            permitted_by = "RBAC"

        for name in self.config.get("guards", {}).get(action, []):
            effect, reason = POLICIES[name](subject, resource, {}, ctx, self)
            evaluated.append(f"{name}={effect}")
            if effect != PERMIT:
                return Decision(False, action, name, reason, evaluated)

        return Decision(True, action, permitted_by, "permitted", evaluated)


# ---------------------------------------------------------------------------
# Adapters: build Subject / Resource from database objects only.
# ---------------------------------------------------------------------------

def subject_from_user(user) -> Subject:
    if user is None or not getattr(user, "is_authenticated", False):
        return ANONYMOUS
    return Subject(
        user_id=user.id,
        roles=frozenset(user.roles) or frozenset({"anonymous"}),
        seller_verification=user.seller_verification,
        status=user.status,
        must_change_credentials=bool(user.must_change_credentials),
    )


def resource_from(obj: Any) -> Resource | None:
    from ..models import Order, Product, User  # local import avoids a cycle

    if obj is None or isinstance(obj, Resource):
        return obj
    if isinstance(obj, Order):
        return Resource(kind="order", buyer_id=obj.buyer_id, seller_id=obj.seller_id, status=obj.status)
    if isinstance(obj, Product):
        return Resource(kind="product", seller_id=obj.seller_id, status=obj.status)
    if isinstance(obj, User):
        return Resource(kind="user", user_id=obj.id)
    if isinstance(obj, (list, tuple)):
        items: Iterable = obj
        return Resource(kind="products", seller_ids=tuple(p.seller_id for p in items))
    raise TypeError(f"cannot build resource from {type(obj).__name__}")
