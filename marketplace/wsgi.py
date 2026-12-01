import threading

from app import create_app
from app.audit import audit
from app.services.checkout import recover_pending

app = create_app()


def _recover_checkouts():
    interval = threading.Event()
    while not interval.wait(5):
        try:
            recover_pending(app)
        except Exception as exc:
            with app.app_context():
                audit("checkout.recovery_error", kind=type(exc).__name__)


threading.Thread(target=_recover_checkouts, name="checkout-recovery", daemon=True).start()
