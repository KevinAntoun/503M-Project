"""Web interface for visitors, Buyers and Sellers (server-rendered, Jinja2).

Every route has @policy_required(...). Templates auto-escape output (XSS).
Every POST form carries a CSRF token (Flask-WTF CSRFProtect).
"""
import uuid

from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user

from ..audit import audit
from ..extensions import db, limiter
from ..models import ORDER_FAILED, PRODUCT_DRAFT, PRODUCT_PUBLISHED, CheckoutAttempt, Order, Product
from ..security.authz import policy_required
from ..security.policy import COLLECTION
from ..security.ratelimit import checkout_limit, coupon_limit, limit_login_email, limit_login_ip, register_limit, user_key
from ..services import accounts, checkout as checkout_svc, orders as orders_svc, products as products_svc
from ..services.coupons import normalize_code
from ..services.errors import ServiceError

web_bp = Blueprint("web", __name__)

TAMPER_FIELDS = {"price", "prices", "unit_price", "total", "subtotal", "discount", "amount", "status", "paid",
                 "payment_status", "seller_id", "buyer_id"}


# --- resource loaders (attributes always come from the database) -------------

def _load_order(public_id: str) -> Order:
    order = Order.query.filter_by(public_id=str(public_id)).first()
    if order is None:
        abort(404)
    return order


def _load_product(product_id: int) -> Product:
    product = db.session.get(Product, product_id)
    if product is None:
        abort(404)
    return product


def _checkout_products(**_):
    return checkout_svc.load_products_for_policy(request.form.getlist("product_id"))


def _safe_next(target: str | None) -> str:
    # Prevent open redirects: only local paths like "/orders".
    if (target and target.startswith("/") and not target.startswith("//") and "\\" not in target
            and all(ord(ch) >= 32 and ord(ch) != 127 for ch in target)):
        return target
    return url_for("web.catalog")


def _start_browser_session(user):
    raw = accounts.issue_web_session(user, session.get("web_session"))
    session.clear()
    login_user(user)
    session["web_session"] = raw
    session.permanent = True


# --- public ------------------------------------------------------------------

@web_bp.get("/")
@policy_required("catalog.browse")
def catalog():
    q = request.args.get("q", "")
    after = request.args.get("after")
    items, next_cursor = products_svc.search_published(q, after)
    return render_template("catalog.html", products=items, q=q, after=after, next_cursor=next_cursor)


@web_bp.get("/products/<int:product_id>")
@policy_required("catalog.browse")
def product_detail(product_id):
    try:
        product = products_svc.get_published_or_404(product_id)  # Drafts are never shown here
    except ServiceError:
        abort(404)
    return render_template("product.html", product=product)


@web_bp.route("/register", methods=["GET", "POST"])
@policy_required("auth.register")
@limiter.limit(register_limit, methods=["POST"])
def register():
    if request.method == "POST":
        try:
            accounts.register_buyer(request.form.get("full_name"), request.form.get("email"),
                                    request.form.get("phone"), request.form.get("password"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("register.html", form=request.form), 400
        flash("Account created. Please log in.", "ok")
        return redirect(url_for("web.login"))
    return render_template("register.html", form={})


@web_bp.route("/login", methods=["GET", "POST"])
@policy_required("auth.login")
@limit_login_ip
@limit_login_email
def login():
    if request.method == "POST":
        try:
            user = accounts.authenticate(request.form.get("email"), request.form.get("password"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("login.html"), err.status
        _start_browser_session(user)
        if user.must_change_credentials:
            flash("The default admin must change email and password via the API first.", "error")
        return redirect(_safe_next(request.args.get("next")))
    return render_template("login.html")


@web_bp.post("/logout")
@policy_required("auth.logout")
def logout():
    audit("auth.logout", user_id=current_user.id)
    accounts.revoke_web_session(session.get("web_session"))
    logout_user()
    session.clear()
    return redirect(url_for("web.catalog"))


@web_bp.route("/account/password", methods=["GET", "POST"])
@policy_required("account.change_password")
def change_password():
    if request.method == "POST":
        try:
            user = current_user._get_current_object()
            accounts.change_password(user, request.form.get("current_password"), request.form.get("new_password"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("password.html"), 400
        _start_browser_session(user)
        flash("Password changed. Other sessions were logged out.", "ok")
        return redirect(url_for("web.catalog"))
    return render_template("password.html")


@web_bp.route("/account/become-seller", methods=["GET", "POST"])
@policy_required("seller.apply")
def become_seller():
    if request.method == "POST":
        try:
            accounts.apply_as_seller(current_user._get_current_object(), request.form.get("store_name"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("become_seller.html"), 400
        flash("Seller application sent. An admin must verify you before you can publish.", "ok")
        return redirect(url_for("web.seller_products"))
    return render_template("become_seller.html")


# --- buyer: checkout -----------------------------------------------------------

def _reject_tampering():
    extra = TAMPER_FIELDS & set(request.form.keys())
    if extra:
        # Ignored anyway (server computes everything) but worth an alert.
        audit("security.alert", kind="client_sent_price_fields", fields=",".join(sorted(extra)),
              user_id=current_user.id)


@web_bp.get("/checkout")
@policy_required("checkout.view")
def checkout_page():
    pending = CheckoutAttempt.query.filter_by(buyer_id=current_user.id).first()
    if pending is not None:
        return redirect(url_for("web.checkout_pending", attempt_id=pending.public_id))
    # A fresh idempotency key per checkout page. Re-submitting the same form
    # (double click, refresh, replay in Burp) reuses it -> no double charge.
    return render_template("checkout.html", idempotency_key=str(uuid.uuid4()))


@web_bp.post("/checkout/quote")
@policy_required("checkout.quote", load=_checkout_products)
@limiter.limit(coupon_limit, key_func=user_key)
def checkout_quote():
    _reject_tampering()
    items = checkout_svc.parse_items(request.form.getlist("product_id"), request.form.getlist("quantity"))
    code = request.form.get("coupon_code")
    quote = checkout_svc.build_quote(current_user._get_current_object(), items, normalize_code(code))
    raw_key = request.form.get("idempotency_key")
    if raw_key is not None:
        key = checkout_svc.parse_idempotency_key(raw_key)
        quotes = session.get("checkout_quotes", {})
        quotes.pop(key, None)
        quotes[key] = quote.fingerprint()
        session["checkout_quotes"] = dict(list(quotes.items())[-8:])
    return jsonify(quote.to_dict())


@web_bp.post("/checkout")
@policy_required("checkout.pay", load=_checkout_products)
@limiter.limit(checkout_limit, key_func=user_key)
def checkout_submit():
    _reject_tampering()
    try:
        req = checkout_svc.parse_checkout_request(
            request.form.getlist("product_id"), request.form.getlist("quantity"),
            request.form.get("shipping_address"), request.form.get("coupon_code"),
            request.form.get("card_label"), request.form.get("idempotency_key"))
        quoted = session.get("checkout_quotes", {}).get(req.idempotency_key)
        order, replayed = checkout_svc.checkout(current_user._get_current_object(), req, quoted)
    except ServiceError as err:
        flash(err.message, "error")
        return redirect(url_for("web.checkout_page"))
    if isinstance(order, CheckoutAttempt):
        session["clear_cart_order"] = order.public_id
        return redirect(url_for("web.checkout_pending", attempt_id=order.public_id))
    if order.status == ORDER_FAILED:
        if order.charge_id is None:
            flash("The payment could not be verified. The order was recorded as Failed.", "error")
        else:
            flash("Payment was declined. Your cart is ready to retry.", "error")
    elif replayed:
        flash("This checkout was already processed. No second charge was made.", "ok")
    else:
        flash("Payment approved. Thank you for your order!", "ok")
        session["clear_cart_order"] = order.public_id
    return redirect(url_for("web.order_detail", public_id=order.public_id))


@web_bp.get("/checkout/pending/<uuid:attempt_id>")
@policy_required("checkout.view")
def checkout_pending(attempt_id):
    public_id = str(attempt_id)
    if CheckoutAttempt.query.filter_by(public_id=public_id, buyer_id=current_user.id).first() is not None:
        return render_template("checkout_pending.html"), 202, {"Retry-After": "10"}
    if Order.query.filter_by(public_id=public_id, buyer_id=current_user.id).first() is None:
        abort(404)
    return redirect(url_for("web.order_detail", public_id=public_id))


# --- buyer: orders ---------------------------------------------------------------

@web_bp.get("/orders")
@policy_required("order.list_own", load=lambda **_: COLLECTION)
def my_orders():
    rows = Order.query.filter_by(buyer_id=current_user.id).order_by(Order.id.desc()).all()
    pending = CheckoutAttempt.query.filter_by(buyer_id=current_user.id).first()
    return render_template("orders.html", orders=rows, pending=pending)


@web_bp.get("/orders/<public_id>")
@policy_required("order.view", load=lambda public_id: _load_order(public_id))
def order_detail(public_id):
    order = g.authz_resource
    paid_items = None
    if session.get("clear_cart_order") == order.public_id:
        session.pop("clear_cart_order")
        if order.status != ORDER_FAILED:
            paid_items = {str(item.product_id): item.quantity for item in order.items}
    return render_template("order.html", order=order, paid_items=paid_items)


@web_bp.post("/orders/<public_id>/confirm-delivery")
@policy_required("order.confirm_delivery", load=lambda public_id: _load_order(public_id))
def confirm_delivery(public_id):
    try:
        orders_svc.confirm_delivery(g.authz_resource, current_user._get_current_object())
        flash("Delivery confirmed.", "ok")
    except ServiceError as err:
        flash(err.message, "error")
    return redirect(url_for("web.order_detail", public_id=public_id))


# --- seller: products ---------------------------------------------------------

@web_bp.get("/seller/products")
@policy_required("product.list_own", load=lambda **_: COLLECTION)
def seller_products():
    rows = Product.query.filter_by(seller_id=current_user.id).order_by(Product.id.desc()).all()
    return render_template("seller/products.html", products=rows)


@web_bp.route("/seller/products/new", methods=["GET", "POST"])
@policy_required("product.create",
                 context=lambda **_: {"target_status": PRODUCT_PUBLISHED
                                      if request.form.get("status") == PRODUCT_PUBLISHED else PRODUCT_DRAFT})
def seller_product_new():
    if request.method == "POST":
        try:
            products_svc.create_product(current_user._get_current_object(), request.form.get("name"),
                                        request.form.get("description"), request.form.get("price"),
                                        request.form.get("stock"), request.form.get("status"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("seller/product_form.html", product=None, form=request.form), 400
        flash("Product created.", "ok")
        return redirect(url_for("web.seller_products"))
    return render_template("seller/product_form.html", product=None, form={})


@web_bp.route("/seller/products/<int:product_id>/edit", methods=["GET", "POST"])
@policy_required("product.update", load=lambda product_id: _load_product(product_id))
def seller_product_edit(product_id):
    product = g.authz_resource
    if request.method == "POST":
        try:
            products_svc.update_product(product, request.form.get("name"), request.form.get("description"),
                                        request.form.get("price"), request.form.get("stock"),
                                        request.form.get("revision"))
        except ServiceError as err:
            flash(err.message, "error")
            return render_template("seller/product_form.html", product=product, form=request.form,
                                   stale=err.status == 409), err.status
        flash("Product updated.", "ok")
        return redirect(url_for("web.seller_products"))
    form = {"name": product.name, "description": product.description,
            "price": f"{product.price_cents // 100}.{product.price_cents % 100:02d}", "stock": product.stock,
            "revision": product.updated_at.isoformat()}
    return render_template("seller/product_form.html", product=product, form=form)


@web_bp.post("/seller/products/<int:product_id>/publish")
@policy_required("product.publish", load=lambda product_id: _load_product(product_id),
                 context=lambda **_: {"target_status": PRODUCT_PUBLISHED})
def seller_product_publish(product_id):
    products_svc.set_status(g.authz_resource, PRODUCT_PUBLISHED)
    flash("Product published.", "ok")
    return redirect(url_for("web.seller_products"))


@web_bp.post("/seller/products/<int:product_id>/unpublish")
@policy_required("product.unpublish", load=lambda product_id: _load_product(product_id))
def seller_product_unpublish(product_id):
    products_svc.set_status(g.authz_resource, PRODUCT_DRAFT)
    flash("Product moved back to Draft.", "ok")
    return redirect(url_for("web.seller_products"))


# --- seller: orders -----------------------------------------------------------

@web_bp.get("/seller/orders")
@policy_required("seller_order.list", load=lambda **_: COLLECTION)
def seller_orders():
    rows = (Order.query.filter(Order.seller_id == current_user.id, Order.status != ORDER_FAILED)
            .order_by(Order.id.desc()).all())
    return render_template("seller/orders.html", orders=rows)


@web_bp.post("/seller/orders/<public_id>/ship")
@policy_required("seller_order.ship", load=lambda public_id: _load_order(public_id))
def seller_order_ship(public_id):
    try:
        orders_svc.ship(g.authz_resource, current_user._get_current_object(), request.form.get("tracking_number"))
        flash("Order marked as Shipped.", "ok")
    except ServiceError as err:
        flash(err.message, "error")
    return redirect(url_for("web.seller_orders"))

