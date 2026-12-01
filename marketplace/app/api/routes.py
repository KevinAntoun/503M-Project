"""JSON API (Bearer-token authentication). Used for Admin and Finance Officer
features (API-only, call them from Swagger UI or Postman), plus login and the
public catalog. Session cookies are ignored here, so CSRF is not possible."""
import os

from flask import Blueprint, abort, g, jsonify, request, send_from_directory
from swagger_ui_bundle import swagger_ui_path

from ..audit import audit
from ..extensions import db, limiter
from ..models import ApiToken, Coupon, Payment, User
from ..security.authz import load_bearer_user, policy_required
from ..security.ratelimit import email_key, failed_login, login_email_limit, login_ip_limit, register_limit
from ..services import accounts, coupons as coupons_svc, products as products_svc
from ..services.errors import ServiceError

api_bp = Blueprint("api", __name__)
DOCS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "docs")
OPENAPI_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "openapi.yaml")


@api_bp.before_request
def _bearer_auth():
    g.api_user = load_bearer_user()


def _json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ServiceError("Request body must be a JSON object.", 400)
    return data


def _load_user(user_id: int) -> User:
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    return user


# --- Auth --------------------------------------------------------------------

@api_bp.post("/auth/register")
@policy_required("auth.register")
@limiter.limit(register_limit)
def api_register():
    d = _json_body()
    user = accounts.register_buyer(d.get("full_name"), d.get("email"), d.get("phone"), d.get("password"))
    return jsonify(accounts.user_to_dict(user)), 201


@api_bp.post("/auth/login")
@policy_required("auth.login")
@limiter.limit(login_ip_limit, deduct_when=failed_login)
@limiter.limit(login_email_limit, key_func=email_key, deduct_when=failed_login)
def api_login():
    d = _json_body()
    user = accounts.authenticate(d.get("email"), d.get("password"))
    raw, token = accounts.issue_api_token(user)
    return jsonify(token=raw, token_type="Bearer", expires_at=token.expires_at.isoformat() + "Z",
                   must_change_credentials=user.must_change_credentials, roles=sorted(user.roles))


@api_bp.post("/auth/logout")
@policy_required("auth.logout")
def api_logout():
    ApiToken.query.filter_by(id=g.api_token_id).delete()
    db.session.commit()
    audit("auth.logout", user_id=g.api_user.id)
    return jsonify(status="logged out")


@api_bp.get("/me")
@policy_required("account.view_self")
def api_me():
    return jsonify(accounts.user_to_dict(g.api_user))


@api_bp.post("/auth/password")
@policy_required("account.change_password")
def api_change_password():
    d = _json_body()
    accounts.change_password(g.api_user, d.get("current_password"), d.get("new_password"))
    raw, token = accounts.issue_api_token(g.api_user)  # old tokens were revoked
    return jsonify(status="password changed", token=raw, expires_at=token.expires_at.isoformat() + "Z")


@api_bp.post("/admin/credentials")
@policy_required("admin.change_credentials")
def api_admin_change_credentials():
    d = _json_body()
    accounts.admin_change_default_credentials(g.api_user, d.get("current_password"), d.get("new_email"),
                                              d.get("new_password"))
    raw, token = accounts.issue_api_token(g.api_user)
    return jsonify(status="credentials changed", token=raw, expires_at=token.expires_at.isoformat() + "Z")


# --- Public catalog ------------------------------------------------------------

@api_bp.get("/products")
@policy_required("catalog.browse")
def api_products():
    return jsonify([products_svc.product_to_dict(p) for p in products_svc.search_published(request.args.get("q"))])


@api_bp.get("/products/<int:product_id>")
@policy_required("catalog.browse")
def api_product(product_id):
    return jsonify(products_svc.product_to_dict(products_svc.get_published_or_404(product_id)))


# --- Finance Officer -------------------------------------------------------------

@api_bp.post("/finance/coupons")
@policy_required("coupon.create")
def api_create_coupon():
    coupon = coupons_svc.create_coupon(g.api_user, _json_body())
    return jsonify(coupons_svc.coupon_to_dict(coupon)), 201


@api_bp.get("/finance/coupons")
@policy_required("coupon.list")
def api_list_coupons():
    return jsonify([coupons_svc.coupon_to_dict(c) for c in Coupon.query.order_by(Coupon.id).all()])


@api_bp.get("/finance/payments")
@policy_required("payment.list")
def api_list_payments():
    rows = Payment.query.order_by(Payment.id.desc()).limit(500).all()
    return jsonify([{
        "id": p.id, "order_id": p.order.public_id, "charge_id": p.charge_id, "status": p.status,
        "amount": f"{p.amount_cents // 100}.{p.amount_cents % 100:02d}", "currency": p.currency,
        "signature_valid": p.signature_valid, "detail": p.detail, "created_at": p.created_at.isoformat(),
    } for p in rows])


# --- Admin ----------------------------------------------------------------------

@api_bp.get("/admin/users")
@policy_required("admin.list_users")
def api_list_users():
    query = User.query.order_by(User.id)
    if request.args.get("seller_status") in ("Unverified", "Verified"):
        from ..models import SellerProfile
        query = query.join(SellerProfile).filter(SellerProfile.verification == request.args["seller_status"])
    return jsonify([accounts.user_to_dict(u) for u in query.all()])


@api_bp.post("/admin/sellers/<int:user_id>/verify")
@policy_required("seller.verify", load=lambda user_id: _load_user(user_id))
def api_verify_seller(user_id):
    accounts.verify_seller(g.api_user, g.authz_resource)
    return jsonify(accounts.user_to_dict(g.authz_resource))


@api_bp.post("/admin/users/<int:user_id>/suspend")
@policy_required("account.suspend", load=lambda user_id: _load_user(user_id))
def api_suspend(user_id):
    accounts.suspend_user(g.api_user, g.authz_resource)
    return jsonify(accounts.user_to_dict(g.authz_resource))


@api_bp.post("/admin/users/<int:user_id>/reactivate")
@policy_required("account.reactivate", load=lambda user_id: _load_user(user_id))
def api_reactivate(user_id):
    accounts.reactivate_user(g.api_user, g.authz_resource)
    return jsonify(accounts.user_to_dict(g.authz_resource))


# --- OpenAPI / Swagger UI ---------------------------------------------------------

@api_bp.get("/openapi.yaml")
@policy_required("docs.view")
def openapi_spec():
    return send_from_directory(os.path.dirname(OPENAPI_PATH), "openapi.yaml", mimetype="application/yaml")


@api_bp.get("/docs")
@policy_required("docs.view")
def swagger_ui():
    return send_from_directory(DOCS_DIR, "index.html")


@api_bp.get("/docs/<path:filename>")
@policy_required("docs.view")
def swagger_assets(filename):
    if filename == "init.js":
        return send_from_directory(DOCS_DIR, "init.js")
    if filename not in {"swagger-ui.css", "swagger-ui-bundle.js", "swagger-ui-standalone-preset.js",
                        "favicon-32x32.png"}:
        abort(404)
    return send_from_directory(swagger_ui_path, filename)
