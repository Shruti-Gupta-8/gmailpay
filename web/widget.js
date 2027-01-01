/* Gmail Pay: Pay-by-email button for any website.
 *
 *   <script src="https://gmailpay.onrender.com/widget.js"></script>
 *   <gmailpay-button to="ana@gmail.com" amount="5"></gmailpay-button>
 *
 * Clicking opens Gmail Pay's sender page in a pop-up, prefilled. The payer signs with their own
 * Stellar wallet (Freighter); the site embedding the button never touches keys or funds.
 * When the payment lands, the button fires a "gmailpay:sent" event with the gift ids and claim links.
 * Also available as a function: GmailPay.pay({ to, amount, note }) -> Promise.
 */
(() => {
  const script = document.currentScript;
  const BASE = script && script.src ? new URL(script.src).origin : "https://gmailpay.onrender.com";

  function pay({ to = "", amount = "", note = "" } = {}) {
    return new Promise((resolve, reject) => {
      const q = new URLSearchParams({ embed: "1" });
      if (to) q.set("to", String(to).trim());
      if (amount) q.set("amount", String(amount).trim());
      if (note) q.set("note", String(note).slice(0, 140));
      const w = window.open(`${BASE}/send.html?${q}`, "gmailpay", "width=580,height=860");
      if (!w) return reject(new Error("Allow pop-ups to pay with Gmail Pay"));
      const timer = setInterval(() => { if (w.closed) { done(); reject(new Error("The payment window was closed")); } }, 700);
      const onMsg = (ev) => {
        if (ev.origin !== BASE || !ev.data || ev.data.type !== "gmailpay:sent") return;
        done();
        resolve(ev.data);
      };
      function done() { clearInterval(timer); window.removeEventListener("message", onMsg); }
      window.addEventListener("message", onMsg);
    });
  }

  class GmailPayButton extends HTMLElement {
    connectedCallback() {
      if (this.shadowRoot) return;
      const amount = this.getAttribute("amount") || "";
      const asset = this.getAttribute("asset") || "USDC";
      const label = this.getAttribute("label") || (amount ? `Pay ${amount} ${asset} by email` : "Pay by email");
      const root = this.attachShadow({ mode: "open" });
      root.innerHTML = `<style>
        button{font:600 15px/1 system-ui,-apple-system,"Segoe UI",Inter,sans-serif;background:#14161a;color:#fff;border:0;border-radius:10px;
          padding:11px 16px 11px 11px;cursor:pointer;display:inline-flex;gap:10px;align-items:center}
        button:hover{background:#2a2e36} button:disabled{opacity:.6;cursor:default}
        .at{display:inline-flex;width:22px;height:22px;border-radius:6px;background:#0b5cff;align-items:center;justify-content:center;font-size:14px}
      </style><button part="button" type="button"><span class="at">@</span><span class="label"></span></button>`;
      root.querySelector(".label").textContent = label;
      const btn = root.querySelector("button");
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          const detail = await pay({ to: this.getAttribute("to"), amount, note: this.getAttribute("note") || "" });
          this.dispatchEvent(new CustomEvent("gmailpay:sent", { detail, bubbles: true, composed: true }));
        } catch (e) {
          this.dispatchEvent(new CustomEvent("gmailpay:cancel", { detail: { reason: e.message }, bubbles: true, composed: true }));
        } finally {
          btn.disabled = false;
        }
      };
    }
  }
  if (!customElements.get("gmailpay-button")) customElements.define("gmailpay-button", GmailPayButton);
  window.GmailPay = { pay, base: BASE };
})();
