// Cart kept in the browser (localStorage). The checkout request carries the
// list of product IDs and quantities. Prices here are DISPLAY ONLY: the server
// ignores any price the browser could send and recalculates everything.
(function () {
  "use strict";
  var KEY = "mvm_cart";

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

  // Clear the cart after a successful checkout.
  if (document.getElementById("clear-cart")) {
    save({ seller: null, items: {} });
  }

  // Product page: add to cart
  var addBtn = document.getElementById("add-btn");
  if (addBtn) {
    addBtn.addEventListener("click", function () {
      var msg = document.getElementById("add-msg");
      var qty = parseInt(document.getElementById("qty").value, 10);
      if (!(qty > 0)) { msg.textContent = "Enter a quantity of at least 1."; return; }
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

  function render() {
    tbody.textContent = "";
    var ids = Object.keys(cart.items);
    document.getElementById("cart-empty").style.display = ids.length ? "none" : "block";
    document.getElementById("pay-btn").disabled = !ids.length;
    ids.forEach(function (id) {
      var item = cart.items[id];
      var tr = document.createElement("tr");
      tr.appendChild(text("td", item.name));
      tr.appendChild(text("td", money(item.price)));
      var tdQty = document.createElement("td");
      var hidden = document.createElement("input");
      hidden.type = "hidden"; hidden.name = "product_id"; hidden.value = id;
      var qty = document.createElement("input");
      qty.type = "number"; qty.name = "quantity"; qty.min = "1"; qty.value = item.qty;
      qty.addEventListener("change", function () {
        var v = parseInt(qty.value, 10);
        if (v > 0) { cart.items[id].qty = v; save(cart); }
      });
      tdQty.appendChild(hidden); tdQty.appendChild(qty);
      tr.appendChild(tdQty);
      var tdRm = document.createElement("td");
      var rm = text("button", "Remove");
      rm.type = "button";
      rm.addEventListener("click", function () {
        delete cart.items[id];
        if (!Object.keys(cart.items).length) cart.seller = null;
        save(cart); render();
      });
      tdRm.appendChild(rm);
      tr.appendChild(tdRm);
      tbody.appendChild(tr);
    });
  }
  render();

  document.getElementById("quote-btn").addEventListener("click", function () {
    var box = document.getElementById("quote");
    box.textContent = "Checking...";
    var data = new FormData(form);
    fetch("/checkout/quote", {
      method: "POST",
      body: data,
      credentials: "same-origin",
      headers: { "X-Requested-With": "fetch", "X-CSRFToken": document.querySelector("meta[name=csrf-token]").content }
    }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
      .then(function (res) {
        box.textContent = "";
        if (!res.ok) { box.appendChild(text("p", res.body.error || "Could not compute the total.")); return; }
        var q = res.body;
        box.appendChild(text("p", "Subtotal: $" + q.subtotal));
        box.appendChild(text("p", "Discount" + (q.coupon ? " (" + q.coupon + ")" : "") + ": -$" + q.discount));
        box.appendChild(text("strong", "Total: $" + q.total + " " + q.currency));
      })
      .catch(function () { box.textContent = "Could not reach the server."; });
  });
})();
