"""Seed data so every rule and policy can be demonstrated.
Safe to run many times: it does nothing if the database is already seeded.
Accounts, passwords and coupon codes are listed in the README."""
from datetime import timedelta

from app import create_app
from app.extensions import db
from app.models import (PRODUCT_DRAFT, PRODUCT_PUBLISHED, ROLE_ADMIN, ROLE_BUYER, ROLE_FINANCE, ROLE_SELLER,
                        SELLER_UNVERIFIED, SELLER_VERIFIED, Coupon, Product, SellerProfile, User, utcnow)
from app.services.accounts import hash_password

USERS = [
    # email, password, name, roles, seller (store, verification) or None, must_change
    ("admin@marketplace.lb", "Admin-Default-2026", "Default Admin", [ROLE_ADMIN], None, True),
    ("finance1@marketplace.lb", "Finance1-Pass-2026", "Fadi Finance", [ROLE_FINANCE], None, False),
    ("finance2@marketplace.lb", "Finance2-Pass-2026", "Farah Finance", [ROLE_FINANCE], None, False),
    ("buyer@marketplace.lb", "Buyer1-Pass-2026", "Alice Buyer", [ROLE_BUYER], None, False),
    ("buyer2@marketplace.lb", "Buyer2-Pass-2026", "Bob Buyer", [ROLE_BUYER], None, False),
    ("seller.verified@marketplace.lb", "Seller1-Pass-2026", "Vera Seller", [ROLE_BUYER, ROLE_SELLER],
     ("Cedar Goods", SELLER_VERIFIED), False),
    ("seller.unverified@marketplace.lb", "Seller2-Pass-2026", "Uma Seller", [ROLE_BUYER, ROLE_SELLER],
     ("New Shop", SELLER_UNVERIFIED), False),
    ("hybrid@marketplace.lb", "Hybrid1-Pass-2026", "Hadi Hybrid", [ROLE_BUYER, ROLE_SELLER],
     ("Hybrid Store", SELLER_VERIFIED), False),
]

PRODUCTS = [
    # seller email, name, description, price_cents, stock, status
    ("seller.verified@marketplace.lb", "Olive Oil 1L", "Cold-pressed extra virgin olive oil.", 1250, 50, PRODUCT_PUBLISHED),
    ("seller.verified@marketplace.lb", "Zaatar Mix 250g", "Thyme, sumac and sesame.", 499, 100, PRODUCT_PUBLISHED),
    ("seller.verified@marketplace.lb", "Last Copy Book", "Only ONE in stock: use it for the race test.", 2000, 1, PRODUCT_PUBLISHED),
    ("seller.verified@marketplace.lb", "Rounding Test Item", "Costs 3.33 to test half-up rounding.", 333, 500, PRODUCT_PUBLISHED),
    ("seller.verified@marketplace.lb", "Secret Draft Item", "Draft: must not be visible or buyable.", 999, 10, PRODUCT_DRAFT),
    ("seller.unverified@marketplace.lb", "Unverified Draft", "Draft of an unverified seller.", 1500, 5, PRODUCT_DRAFT),
    ("hybrid@marketplace.lb", "Hybrid Mug", "Hadi cannot buy his own mug (P3).", 800, 20, PRODUCT_PUBLISHED),
]


def coupons():
    now = utcnow()
    year = timedelta(days=365)
    return [
        dict(code="WELCOME10", type="percentage", percent_bp=1000, valid_from=now - timedelta(days=1),
             valid_until=now + year, max_uses=1000),
        dict(code="SAVE5", type="fixed", amount_cents=500, valid_from=now - timedelta(days=1),
             valid_until=now + year, max_uses=100),
        dict(code="SINGLEUSE", type="percentage", percent_bp=1500, valid_from=now - timedelta(days=1),
             valid_until=now + year, max_uses=1),
        dict(code="EXPIRED20", type="percentage", percent_bp=2000, valid_from=now - timedelta(days=60),
             valid_until=now - timedelta(days=30), max_uses=100),
        dict(code="FUTURE10", type="percentage", percent_bp=1000, valid_from=now + timedelta(days=30),
             valid_until=now + timedelta(days=60), max_uses=100),
        dict(code="BIGFIXED", type="fixed", amount_cents=100_000, valid_from=now - timedelta(days=1),
             valid_until=now + year, max_uses=50),
    ]


def seed():
    if User.query.filter_by(email="admin@marketplace.lb").first() or User.query.count() > 0:
        print("Database already seeded - skipping.")
        return
    by_email = {}
    for email, password, name, roles, seller, must_change in USERS:
        user = User(full_name=name, email=email, phone="+961 70 000000", password_hash=hash_password(password),
                    must_change_credentials=must_change)
        for role in roles:
            user.add_role(role)
        db.session.add(user)
        db.session.flush()
        if seller:
            db.session.add(SellerProfile(user_id=user.id, store_name=seller[0], verification=seller[1],
                                         verified_at=utcnow() if seller[1] == SELLER_VERIFIED else None))
        by_email[email] = user
    for seller_email, name, desc, price, stock, status in PRODUCTS:
        db.session.add(Product(seller_id=by_email[seller_email].id, name=name, description=desc,
                               price_cents=price, stock=stock, status=status))
    finance = by_email["finance1@marketplace.lb"]
    for data in coupons():
        db.session.add(Coupon(created_by=finance.id, **data))
    db.session.commit()
    print("Seed complete.")


if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        seed()
