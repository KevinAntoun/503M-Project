"""Unit tests of the central policy module.
For each policy (P1-P4, SOD1, system checks) there is at least one ALLOW and
one DENY case, plus tests for default-deny, deny-overrides and fail-closed."""
import os

import pytest
import yaml

from app.security import policy as pol
from app.security.policy import ANONYMOUS, COLLECTION, PolicyConfigError, PolicyEngine, Resource, Subject

ENGINE = PolicyEngine()

BUYER = Subject(user_id=1, roles=frozenset({"buyer"}))
BUYER2 = Subject(user_id=2, roles=frozenset({"buyer"}))
SELLER_V = Subject(user_id=10, roles=frozenset({"buyer", "seller"}), seller_verification="Verified")
SELLER_U = Subject(user_id=11, roles=frozenset({"buyer", "seller"}), seller_verification="Unverified")
FINANCE = Subject(user_id=20, roles=frozenset({"finance"}))
ADMIN = Subject(user_id=30, roles=frozenset({"admin"}))


def order(buyer=1, seller=10, status="Paid"):
    return Resource(kind="order", buyer_id=buyer, seller_id=seller, status=status)


def product(seller=10, status="Published"):
    return Resource(kind="product", seller_id=seller, status=status)


def products(*sellers):
    return Resource(kind="products", seller_ids=tuple(sellers))


# --- RBAC --------------------------------------------------------------------

def test_rbac_ok_without_abac():
    d = ENGINE.decide("coupon.create", FINANCE)
    assert d.allowed and d.policy == "RBAC"


def test_rbac_x_denies_and_skips_abac():
    d = ENGINE.decide("checkout.pay", FINANCE, products(10))
    assert not d.allowed and d.policy == "RBAC" and d.evaluated == []


def test_admin_cannot_create_coupons_or_view_payments():
    assert not ENGINE.decide("coupon.create", ADMIN).allowed
    assert not ENGINE.decide("payment.list", ADMIN).allowed


def test_finance_cannot_verify_sellers():
    assert not ENGINE.decide("seller.verify", FINANCE, Resource(kind="user", user_id=10)).allowed


def test_anonymous_can_browse_but_not_checkout():
    assert ENGINE.decide("catalog.browse", ANONYMOUS).allowed
    assert ENGINE.decide("auth.register", ANONYMOUS).allowed
    assert not ENGINE.decide("checkout.pay", ANONYMOUS, products(10)).allowed
    assert not ENGINE.decide("order.list_own", ANONYMOUS, COLLECTION).allowed


def test_staff_cannot_apply_as_seller():
    assert not ENGINE.decide("seller.apply", ADMIN).allowed
    assert not ENGINE.decide("seller.apply", FINANCE).allowed
    assert ENGINE.decide("seller.apply", BUYER).allowed


# --- P1 Ownership --------------------------------------------------------------

def test_p1_buyer_own_order_allowed():
    assert ENGINE.decide("order.view", BUYER, order(buyer=1)).allowed


def test_p1_buyer_other_order_denied():
    d = ENGINE.decide("order.view", BUYER2, order(buyer=1))
    assert not d.allowed and d.policy == "P1"


def test_p1_seller_own_product_allowed_other_denied():
    assert ENGINE.decide("product.update", SELLER_V, product(seller=10)).allowed
    d = ENGINE.decide("product.update", SELLER_U, product(seller=10))
    assert not d.allowed and d.policy == "P1"


def test_p1_collection_is_scoped():
    assert ENGINE.decide("seller_order.list", SELLER_V, COLLECTION).allowed


# --- P2 Seller verification -------------------------------------------------------

def test_p2_verified_can_publish():
    assert ENGINE.decide("product.publish", SELLER_V, product(seller=10, status="Draft"),
                         {"target_status": "Published"}).allowed


def test_p2_unverified_cannot_publish():
    d = ENGINE.decide("product.publish", SELLER_U, product(seller=11, status="Draft"), {"target_status": "Published"})
    assert not d.allowed and d.policy == "P2"


def test_p2_unverified_can_create_draft_only():
    assert ENGINE.decide("product.create", SELLER_U, None, {"target_status": "Draft"}).allowed
    assert not ENGINE.decide("product.create", SELLER_U, None, {"target_status": "Published"}).allowed


# --- P3 No self-dealing -----------------------------------------------------------

def test_p3_buy_others_product_allowed():
    assert ENGINE.decide("checkout.pay", SELLER_V, products(11)).allowed


def test_p3_buy_own_product_denied():
    d = ENGINE.decide("checkout.pay", SELLER_V, products(10))
    assert not d.allowed and d.policy == "P3"


# --- P4 Order state ----------------------------------------------------------------

def test_p4_ship_paid_allowed_ship_shipped_denied():
    assert ENGINE.decide("seller_order.ship", SELLER_V, order(status="Paid")).allowed
    d = ENGINE.decide("seller_order.ship", SELLER_V, order(status="Shipped"))
    assert not d.allowed and d.policy == "P4"


def test_p4_confirm_only_shipped():
    assert ENGINE.decide("order.confirm_delivery", BUYER, order(status="Shipped")).allowed
    for status in ("Paid", "Failed", "Delivered"):
        d = ENGINE.decide("order.confirm_delivery", BUYER, order(status=status))
        assert not d.allowed and d.policy == "P4"


# --- Combining rules ----------------------------------------------------------------

def test_deny_overrides_when_one_policy_denies():
    # P4 permits (Shipped) but P1 denies (not the buyer) -> denied.
    d = ENGINE.decide("order.confirm_delivery", BUYER2, order(buyer=1, status="Shipped"))
    assert not d.allowed and d.policy == "P1"
    assert "P4=Permit" in d.evaluated


def test_default_deny_unknown_action():
    d = ENGINE.decide("order.refund_everything", ADMIN)
    assert not d.allowed and d.policy == "DEFAULT-DENY"


def test_default_deny_when_no_policy_permits(monkeypatch):
    monkeypatch.setitem(pol.POLICIES, "P3", lambda *a: (pol.NOT_APPLICABLE, "n/a"))
    d = ENGINE.decide("checkout.pay", BUYER, products(10))
    assert not d.allowed and d.policy == "DEFAULT-DENY"


def test_fail_closed_on_policy_error(monkeypatch):
    def boom(*_):
        raise RuntimeError("database down")
    monkeypatch.setitem(pol.POLICIES, "P1", boom)
    d = ENGINE.decide("order.view", BUYER, order(buyer=1))
    assert not d.allowed and d.policy == "FAIL-CLOSED"


# --- System checks and separation of duties ---------------------------------------------

def test_suspended_user_denied_everything():
    s = Subject(user_id=1, roles=frozenset({"buyer"}), status="suspended")
    d = ENGINE.decide("order.list_own", s, COLLECTION)
    assert not d.allowed and d.policy == "SYS-ACTIVE"


def test_default_admin_must_change_credentials_first():
    s = Subject(user_id=30, roles=frozenset({"admin"}), must_change_credentials=True)
    d = ENGINE.decide("admin.list_users", s)
    assert not d.allowed and d.policy == "SYS-FIRST-LOGIN"
    assert ENGINE.decide("admin.change_credentials", s).allowed


def test_sod1_admin_cannot_suspend_self():
    d = ENGINE.decide("account.suspend", ADMIN, Resource(kind="user", user_id=30))
    assert not d.allowed and d.policy == "SOD1"
    assert ENGINE.decide("account.suspend", ADMIN, Resource(kind="user", user_id=1)).allowed


# --- Configuration ---------------------------------------------------------------------

def _write_config(tmp_path, mutate):
    with open(os.path.join(os.path.dirname(pol.__file__), "policy_config.yaml"), encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    mutate(cfg)
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(cfg))
    return str(path)


def test_matrix_change_needs_no_code_change(tmp_path):
    def revoke(cfg):
        cfg["matrix"]["coupon.create"]["finance"] = "X"
    engine = PolicyEngine(_write_config(tmp_path, revoke))
    assert not engine.decide("coupon.create", FINANCE).allowed


def test_invalid_config_refuses_to_load(tmp_path):
    def break_it(cfg):
        cfg["matrix"]["coupon.create"]["finance"] = "C"  # C without ABAC policy
    with pytest.raises(PolicyConfigError):
        PolicyEngine(_write_config(tmp_path, break_it))


def test_state_machine_has_no_shortcuts():
    assert ENGINE.next_state("order.confirm_delivery", "Paid") is None
    assert ENGINE.next_state("seller_order.ship", "Delivered") is None
    assert ENGINE.next_state("seller_order.ship", "Paid") == "Shipped"
