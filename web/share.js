// Share card shown after a payment: a claim link per gift, with QR code, WhatsApp, email and copy.
// The link carries only the gift id; the person still has to sign in with the email it was sent to.
import { claimUrl, shareText, claimLinksCsv, requestUrl, requestText } from "./core.js";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function qrSvg(text, cell = 4) {
  if (!window.qrcode) return "";
  const q = window.qrcode(0, "M");
  q.addData(text);
  q.make();
  return q.createSvgTag({ cellSize: cell, margin: 2, scalable: true });
}

/** gifts: [{ id, email, amount }] (amount already formatted). Renders into `el`. */
export function renderShare(el, gifts, asset, origin = location.origin) {
  const rows = gifts.map((g) => ({ ...g, url: claimUrl(origin, g.id) }));
  el.classList.remove("hidden");
  if (rows.length === 1) {
    const g = rows[0];
    const text = shareText(g.amount, asset, g.url);
    const subject = `You've got ${g.amount} ${asset} on Gmail Pay`;
    el.innerHTML = `
      <div class="share">
        <div class="qr" aria-label="QR code for the claim link">${qrSvg(g.url)}</div>
        <div class="share-body">
          <div><strong>Let ${esc(g.email)} know.</strong> <span class="muted">Gift #${g.id} · ${esc(g.amount)} ${esc(asset)}</span></div>
          <div class="mono share-url">${esc(g.url)}</div>
          <div class="share-btns">
            <a class="btnlink" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(text)}">WhatsApp</a>
            <a class="btnlink" href="mailto:${encodeURIComponent(g.email)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(text)}">Email</a>
            <button type="button" class="secondary" data-copy="${esc(g.url)}">Copy link</button>
            ${navigator.share ? `<button type="button" class="secondary" data-native>Share…</button>` : ""}
          </div>
          <div class="muted small">The link only shows the gift. To claim, they sign in with ${esc(g.email)}.</div>
        </div>
      </div>`;
    const n = el.querySelector("[data-native]");
    if (n) n.onclick = () => navigator.share({ title: subject, text, url: g.url }).catch(() => {});
  } else {
    const csv = claimLinksCsv(rows);
    el.innerHTML = `
      <div><strong>Claim links for ${rows.length} people.</strong> <span class="muted">Send each person their own link.</span></div>
      <table class="links"><tbody>${rows.map((g) => `<tr><td>${esc(g.email)}</td><td>${esc(g.amount)} ${esc(asset)}</td>
        <td class="mono">#${g.id}</td><td><button type="button" class="secondary small" data-copy="${esc(g.url)}">Copy link</button>
        <a class="small" href="mailto:${encodeURIComponent(g.email)}?subject=${encodeURIComponent(`You've got ${g.amount} ${asset} on Gmail Pay`)}&body=${encodeURIComponent(shareText(g.amount, asset, g.url))}">Email</a></td></tr>`).join("")}</tbody></table>
      <a class="btnlink" download="gmailpay-claim-links.csv" href="data:text/csv;charset=utf-8,${encodeURIComponent(csv)}">Download all links (CSV)</a>`;
  }
  wireCopy(el);
  return rows;
}

function wireCopy(el) {
  for (const b of el.querySelectorAll("[data-copy]")) {
    b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "Copied ✓"; } catch { b.textContent = "Copy failed"; }
      setTimeout(() => (b.textContent = "Copy link"), 1800);
    };
  }
}

/** A "pay me" link for the signed-in user's own email, with QR code and share buttons. */
export function renderRequest(el, email, amount, asset, note = "", origin = location.origin) {
  const url = requestUrl(origin, email, amount, note);
  const text = requestText(amount, asset, url, note);
  el.classList.remove("hidden");
  el.innerHTML = `
    <div class="share">
      <div class="qr" aria-label="QR code for the payment request">${qrSvg(url)}</div>
      <div class="share-body">
        <div><strong>Ask for ${esc(amount)} ${esc(asset)}.</strong> <span class="muted">Anyone with the link can pay ${esc(email)}.</span></div>
        <div class="mono share-url">${esc(url)}</div>
        <div class="share-btns">
          <a class="btnlink" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(text)}">WhatsApp</a>
          <a class="btnlink" href="mailto:?subject=${encodeURIComponent(`Payment request: ${amount} ${asset}`)}&body=${encodeURIComponent(text)}">Email</a>
          <button type="button" class="secondary" data-copy="${esc(url)}">Copy link</button>
          ${navigator.share ? `<button type="button" class="secondary" data-native>Share…</button>` : ""}
        </div>
        <div class="muted small">They can pay from their own Gmail Pay balance (Google sign-in) or from any Stellar wallet. The link shows your email to whoever you send it to.</div>
      </div>
    </div>`;
  const n = el.querySelector("[data-native]");
  if (n) n.onclick = () => navigator.share({ title: "Payment request", text, url }).catch(() => {});
  wireCopy(el);
  return url;
}
