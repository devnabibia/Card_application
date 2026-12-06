const $ = (id) => document.getElementById(id);
const state = { token: sessionStorage.getItem("cardspace_token") || "", cards: [], transactions: [], user: null, register: false, searchTimer: null };
const api = async (path, options = {}) => {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
  const data = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data?.error || data?.detail || `Request failed (${response.status})`);
  return data;
};
const money = (value) => new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(Number(value || 0));
const date = (value) => new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const safe = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
const notice = (message, target = "app-notice") => { $(target).textContent = message || ""; };
function showAuth() { $("auth-view").hidden = false; $("app-view").hidden = true; }
function showApp() { $("auth-view").hidden = true; $("app-view").hidden = false; }
function authMode() {
  $("auth-title").textContent = state.register ? "Create your account" : "Sign in to your account";
  $("auth-eyebrow").textContent = state.register ? "GET STARTED" : "WELCOME BACK";
  $("auth-subtitle").textContent = state.register ? "Create an account to organise your cards." : "Your cards and activity are waiting.";
  $("auth-submit").innerHTML = state.register ? "Create account <span>→</span>" : "Sign in <span>→</span>";
  $("switch-copy").textContent = state.register ? "Already have an account?" : "New to Cardspace?";
  $("switch-auth").textContent = state.register ? "Sign in" : "Create an account";
  $("auth-password").autocomplete = state.register ? "new-password" : "current-password";
  $("auth-password").setAttribute("minlength", state.register ? "8" : "1");
}
async function loadDashboard() {
  const [user, cards, summary, transactions] = await Promise.all([
    api("/api/v1/users/me"), api("/api/v1/cards"), api("/api/v1/transactions/summary"), api("/api/v1/transactions")
  ]);
  state.user = user; state.cards = cards; state.transactions = transactions;
  $("profile-email").textContent = user.email; $("avatar").textContent = user.email.slice(0,1).toUpperCase(); $("top-avatar").textContent = user.email.slice(0,1).toUpperCase();
  const hour = new Date().getHours(); $("greeting").textContent = `${hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening"}`;
  $("active-count").textContent = summary.active_card_count ?? 0;
  $("passive-count").textContent = summary.passive_card_count ?? 0;
  $("active-spend").textContent = money(summary.active_card_total_spending);
  $("passive-spend").textContent = money(summary.passive_card_total_spending);
  renderCards(); renderTransactions(transactions); renderTransactionCardOptions();
}
function renderCards() {
  $("cards-list").innerHTML = state.cards.length ? state.cards.map(card => {
    const system = card.label.toUpperCase() === "SYSTEM CARD";
    return `<article class="card-tile ${system ? "system" : ""}">
      <div class="card-top"><strong>${safe(card.label)}</strong><span class="status">${safe(card.status)}</span></div>
      <p class="card-number">${safe(card.card_no)}</p>
      <div class="card-bottom"><small>${system ? "DEFAULT ACCOUNT CARD" : "CARD REFERENCE"}</small>
        <div class="card-actions">${card.status === "ACTIVE" ? `<button data-action="deactivate" data-id="${card.id}">Deactivate</button>` : `<button data-action="activate" data-id="${card.id}">Activate</button>`}${system ? "" : `<button data-action="delete" data-id="${card.id}">Delete</button>`}</div>
      </div></article>`;
  }).join("") : '<div class="empty-state">No cards yet. Add a card to get started.</div>';
}
function renderTransactions(rows) {
  const cards = new Map(state.cards.map(card => [card.id, card.label]));
  $("transactions-list").innerHTML = rows.length ? rows.map(tx => `<tr><td>${safe(tx.description)}</td><td>${safe(cards.get(tx.card_id) || "Card")}</td><td>${safe(date(tx.date_created))}</td><td class="amount-cell">${money(tx.amount)}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No transactions found.</td></tr>';
}
function renderTransactionCardOptions() {
  const active = state.cards.filter(card => card.status === "ACTIVE");
  $("transaction-card").innerHTML = active.length ? active.map(card => `<option value="${card.id}">${safe(card.label)} · ${safe(card.card_no)}</option>`).join("") : '<option value="">No active cards — activate a card first</option>';
  $("show-transaction-form").disabled = active.length === 0;
}
async function refresh() { try { notice(""); await loadDashboard(); } catch (error) { notice(error.message); if (/token|unauthor/i.test(error.message)) signOut(); } }
function signOut() { state.token = ""; sessionStorage.removeItem("cardspace_token"); state.user = null; showAuth(); }
$("switch-auth").addEventListener("click", () => { state.register = !state.register; notice("", "auth-notice"); authMode(); });
$("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault(); notice("", "auth-notice"); $("auth-submit").disabled = true;
  try {
    const body = { email: $("auth-email").value.trim(), password: $("auth-password").value };
    const result = await api(state.register ? "/api/v1/auth/register" : "/api/v1/auth/login", { method: "POST", body: JSON.stringify(body) });
    state.token = result.access_token; sessionStorage.setItem("cardspace_token", state.token); showApp(); await refresh();
  } catch (error) { notice(error.message, "auth-notice"); }
  finally { $("auth-submit").disabled = false; }
});
$("sign-out").addEventListener("click", signOut);
$("refresh").addEventListener("click", refresh);
$("show-card-form").addEventListener("click", () => { $("card-form").hidden = false; $("card-label").focus(); });
$("cancel-card").addEventListener("click", () => { $("card-form").reset(); $("card-form").hidden = true; });
$("card-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try { await api("/api/v1/cards", { method:"POST", body:JSON.stringify({ label:$("card-label").value.trim(), card_no:$("card-number").value.trim() }) }); $("card-form").reset(); $("card-form").hidden = true; notice("Card added."); await refresh(); }
  catch(error) { notice(error.message); }
});
$("cards-list").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]"); if (!button) return;
  const { action, id } = button.dataset;
  try {
    if (action === "delete" && !confirm("Delete this card and its transaction history?")) return;
    if (action === "delete") await api(`/api/v1/cards/${id}`, { method:"DELETE" });
    else await api(`/api/v1/cards/${id}/${action}`, { method:"POST" });
    notice(action === "delete" ? "Card deleted." : `Card ${action}d.`); await refresh();
  } catch(error) { notice(error.message); }
});
$("show-transaction-form").addEventListener("click", () => { $("transaction-form").hidden = false; });
$("cancel-transaction").addEventListener("click", () => { $("transaction-form").reset(); $("transaction-form").hidden = true; });
$("transaction-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/v1/transactions", { method:"POST", body:JSON.stringify({ card_id:Number($("transaction-card").value), amount:Number($("transaction-amount").value), description:$("transaction-description").value.trim() }) });
    $("transaction-form").reset(); $("transaction-form").hidden = true; notice("Transaction recorded."); await refresh();
  } catch(error) { notice(error.message); }
});
$("transaction-search").addEventListener("input", () => {
  clearTimeout(state.searchTimer);
  state.searchTimer = setTimeout(async () => {
    const keyword = $("transaction-search").value.trim();
    try { const rows = await api("/api/v1/transactions" + (keyword ? "?keyword=" + encodeURIComponent(keyword) : "")); renderTransactions(rows); }
    catch(error) { notice(error.message); }
  }, 250);
});
authMode();
if (state.token) { showApp(); refresh(); } else showAuth();