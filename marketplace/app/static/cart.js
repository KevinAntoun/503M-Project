// Cart kept in the browser (localStorage). The checkout request carries the
// list of product IDs and quantities. Prices here are DISPLAY ONLY: the server
// ignores any price the browser could send and recalculates everything.
(function () {
  "use strict";
  var owner = document.body.dataset.cartOwner;
  if (!owner) return;
  var KEY = "mvm_cart:" + owner;

  function load() {
    try { return JSON.parse(localStorage.getItem(KEY)) || { seller: null, items: {} }; }
    catch (e) { return { seller: null, items: {} }; }
  }
  function save(cart) {
    try { localStorage.setItem(KEY, JSON.stringify(cart)); } catch (e) { /* ignore */ }
    updateCount(cart);
  }
  function updateCount(cart) {
    var el = document.getElementById("cart-count");
    if (!el) return;
    var n = Object.keys(cart.items).length;
    el.textContent = n ? "(" + n + ")" : "";
  }
  function money(cents) {
    return "$" + (Math.floor(cents / 100)).toLocaleString() + "." + String(cents % 100).padStart(2, "0");
  }
  function text(tag, value) {
    var el = document.createElement(tag);
    el.textContent = value; // textContent, never innerHTML -> no XSS
    return el;
  }

  var cart = load();
  updateCount(cart);

  // A successful checkout clears the purchased cart once. Keep later edits.
  var clearCart = document.getElementById("clear-cart");
  if (clearCart) {
    var paidItems = JSON.parse(clearCart.dataset.items);
    var paidIds = Object.keys(paidItems);
    if (paidIds.length === Object.keys(cart.items).length && paidIds.every(function (id) {
      return cart.items[id] && cart.items[id].qty === paidItems[id];
    })) {
      cart = { seller: null, items: {} };
      save(cart);
    }
  }

  // Product page: add to cart
  var addBtn = document.getElementById("add-btn");
  if (addBtn) {
    addBtn.addEventListener("click", function () {
      var msg = document.getElementById("add-msg");
      var input = document.getElementById("qty");
      if (!input.checkValidity() || !input.value) {
        msg.textContent = "Enter a whole quantity from 1 to " + input.max + ".";
        return;
      }
      var qty = Number(input.value);
      var seller = addBtn.dataset.seller;
      if (cart.seller && cart.seller !== seller && Object.keys(cart.items).length) {
        msg.textContent = "Your cart has items from another seller. One seller per order.";
        return;
      }
      cart.seller = seller;
      cart.items[addBtn.dataset.id] = {
        name: addBtn.dataset.name, price: parseInt(addBtn.dataset.price, 10), qty: qty
      };
      save(cart);
      msg.textContent = "Added to cart.";
    });
  }

  // Checkout page
  var form = document.getElementById("checkout-form");
  if (!form) return;
  var tbody = document.querySelector("#cart-table tbody");
  var box = document.getElementById("quote");
  var pay = document.getElementById("pay-btn");
  var quoteRequested = false;
  var quoteCurrent = false;
  var quoteVersion = 0;

  function updatePay() {
    pay.disabled = !Object.keys(cart.items).length || (quoteRequested && !quoteCurrent);
  }

  function invalidateQuote() {
    quoteVersion += 1;
    quoteCurrent = false;
    box.textContent = quoteRequested ? "Cart changed. Check the total again before paying." : "";
    updatePay();
  }

  function render() {
    tbody.textContent = "";
    var ids = Object.keys(cart.items);
    document.getElementById("cart-empty").style.display = ids.length ? "none" : "block";
    updatePay();
    ids.forEach(function (id) {
      var item = cart.items[id];
      var tr = document.createElement("tr");
      tr.appendChild(text("td", item.name));
      tr.appendChild(text("td", money(item.price)));
      var tdQty = document.createElement("td");
      var hidden = document.createElement("input");
      hidden.type = "hidden"; hidden.name = "product_id"; hidden.value = id;
      var qty = document.createElement("input");
      qty.type = "number"; qty.name = "quantity"; qty.min = "1"; qty.required = true; qty.value = item.qty;
      qty.addEventListener("input", function () {
        if (qty.checkValidity()) { cart.items[id].qty = Number(qty.value); save(cart); }
        invalidateQuote();
      });
      tdQty.appendChild(hidden); tdQty.appendChild(qty);
      tr.appendChild(tdQty);
      var tdRm = document.createElement("td");
      var rm = text("button", "Remove");
      rm.type = "button";
      rm.addEventListener("click", function () {
        delete cart.items[id];
        if (!Object.keys(cart.items).length) cart.seller = null;
        save(cart); render(); invalidateQuote();
      });
      tdRm.appendChild(rm);
      tr.appendChild(tdRm);
      tbody.appendChild(tr);
    });
  }
  render();
  form.elements.coupon_code.addEventListener("input", invalidateQuote);

  document.getElementById("quote-btn").addEventListener("click", function () {
    var version = ++quoteVersion;
    quoteRequested = true;
    quoteCurrent = false;
    updatePay();
    box.textContent = "Checking...";
    var data = new FormData(form);
    fetch("/checkout/quote", {
      method: "POST",
      body: data,
      credentials: "same-origin",
      headers: { "X-Requested-With": "fetch", "X-CSRFToken": document.querySelector("meta[name=csrf-token]").content }
    }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
      .then(function (res) {
        if (version !== quoteVersion) return;
        box.textContent = "";
        if (!res.ok) { box.appendChild(text("p", res.body.error || "Could not compute the total.")); return; }
        var q = res.body;
        box.appendChild(text("p", "Subtotal: $" + q.subtotal));
        box.appendChild(text("p", "Discount" + (q.coupon ? " (" + q.coupon + ")" : "") + ": -$" + q.discount));
        box.appendChild(text("strong", "Total: $" + q.total + " " + q.currency));
        quoteCurrent = true;
        updatePay();
      })
      .catch(function () {
        if (version === quoteVersion) box.textContent = "Could not reach the server.";
      });
  });
})();
