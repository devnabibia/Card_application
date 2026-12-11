const $ = (id) => document.getElementById(id);
const state = { token: sessionStorage.getItem("cardspace_token") || "", cards: [], transactions: [], user: null, register: false, mfaChallenge: false, searchTimer: null, transactionRequestKey: null, wallet: null, walletHistory: [], walletStatement: null, notifications: [], unreadNotifications: 0, hasWalletPIN: false, walletLimits: null, walletDisputes: [], walletSessions: [], securityActivity: [] };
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
  $("auth-title").textContent = state.mfaChallenge ? "Verify your sign-in" : state.register ? "Create your account" : "Sign in to your account";
  $("auth-eyebrow").textContent = state.mfaChallenge ? "TWO-STEP VERIFICATION" : state.register ? "GET STARTED" : "WELCOME BACK";
  $("auth-subtitle").textContent = state.mfaChallenge ? "Enter the current six-digit code from your authenticator app." : state.register ? "Create an account to organise your cards." : "Your cards and activity are waiting.";
  $("auth-submit").innerHTML = state.mfaChallenge ? "Verify code <span>→</span>" : state.register ? "Create account <span>→</span>" : "Sign in <span>→</span>";
  $("switch-copy").textContent = state.register ? "Already have an account?" : "New to Cardspace?";
  $("switch-auth").textContent = state.register ? "Sign in" : "Create an account";
  $("auth-password").autocomplete = state.register ? "new-password" : "current-password";
  $("auth-password").setAttribute("minlength", state.register ? "8" : "1");
  $("auth-mfa-label").hidden = !state.mfaChallenge;
  $("auth-mfa-code").required = state.mfaChallenge;
}
async function loadDashboard() {
  const [user, cards, summary, transactions, approvals, trend, report, wallet, walletHistory, walletProfile, pinStatus, notifications, walletLimits, walletDisputes, walletSessions, securityActivity] = await Promise.all([
    api("/api/v1/users/me"), api("/api/v1/cards"), api("/api/v1/transactions/summary"), api("/api/v1/transactions"), api("/api/v1/approvals"), api("/api/v1/transactions/trend"), api("/api/v1/transactions/report"), api("/api/v1/wallet"), api("/api/v1/wallet/transfers"), api("/api/v1/wallet/profile"), api("/api/v1/wallet/pin"), api("/api/v1/notifications"), api("/api/v1/wallet/limits"), api("/api/v1/wallet/disputes"), api("/api/v1/wallet/sessions"), api("/api/v1/auth/activity")
  ]);
  state.user = user; state.cards = cards; state.transactions = transactions; state.approvals = approvals; state.wallet = wallet; state.walletHistory = walletHistory; state.walletProfile = walletProfile; state.walletLimits = walletLimits; state.walletDisputes = walletDisputes; state.walletSessions = walletSessions; state.securityActivity = securityActivity; state.hasWalletPIN = Boolean(pinStatus.has_pin); state.notifications = notifications.items || []; state.unreadNotifications = notifications.unread_count || 0;
  $("wallet-username").value = walletProfile.username || "";
  $("wallet-phone").value = walletProfile.phone_number || "";
  $("profile-email").textContent = user.email; $("avatar").textContent = user.email.slice(0,1).toUpperCase(); $("top-avatar").textContent = user.email.slice(0,1).toUpperCase();
  const hour = new Date().getHours(); $("greeting").textContent = `${hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening"}`;
  $("active-count").textContent = summary.active_card_count ?? 0;
  $("passive-count").textContent = summary.passive_card_count ?? 0;
  $("active-spend").textContent = money(summary.active_card_total_spending);
  $("passive-spend").textContent = money(summary.passive_card_total_spending);
  renderCards(); renderTransactions(transactions); renderTransactionCardOptions(); renderMyApprovals(approvals); renderSpendingTrend(trend); renderSpendingReport(report); renderWallet(wallet, walletHistory); renderWalletLimits(walletLimits); renderWalletDisputes(walletDisputes); renderWalletSessions(walletSessions); renderSecurityActivity(securityActivity); renderNotifications(); updatePINStatus();
  $("mfa-status").textContent = user.mfa_enabled ? "Authenticator verification is active for this account." : "Authenticator verification is currently off.";
  $("mfa-status-pill").textContent = user.mfa_enabled ? "ENABLED" : "DISABLED";
  $("mfa-setup-button").hidden = Boolean(user.mfa_enabled);
  $("mfa-setup-details").hidden = true;
  $("mfa-disable-form").hidden = !user.mfa_enabled;
  const isAdmin = user.role === "ADMIN";
  $("admin-nav").hidden = !isAdmin;
  $("admin").hidden = !isAdmin;
  if (isAdmin) await loadAdminDashboard();
}

function updatePINStatus() { $("wallet-pin-status").textContent = state.hasWalletPIN ? "A transaction PIN is active. Enter your current PIN to change it." : "Set a six-digit PIN before making wallet transfers."; $("wallet-pin-current-label").hidden = !state.hasWalletPIN; $("wallet-pin-current").required = state.hasWalletPIN; $("wallet-pin-save").textContent = state.hasWalletPIN ? "Change transaction PIN" : "Set transaction PIN"; }
function renderNotifications() { $("notification-count").textContent = state.unreadNotifications > 99 ? "99+" : String(state.unreadNotifications); $("notification-count").hidden = state.unreadNotifications === 0; $("notifications-list").innerHTML = state.notifications.length ? state.notifications.map(item => `<article class="notification-item ${item.read_at ? "" : "unread"}"><div><strong>${safe(item.title)}</strong><p>${safe(item.message)}</p><small>${safe(date(item.created_at))}${item.reference ? " · " + safe(item.reference) : ""}</small></div>${item.read_at ? "" : `<button type="button" class="mini-action" data-notification-read="${item.id}">Mark read</button>`}</article>`).join("") : '<p class="empty-state">You are all caught up.</p>'; }
async function refreshNotifications() { const result = await api("/api/v1/notifications"); state.notifications = result.items || []; state.unreadNotifications = result.unread_count || 0; renderNotifications(); }
function renderWallet(wallet, rows) {
  $("wallet-balance").textContent = `KES ${money(wallet?.balance)}`;
  if (wallet?.frozen) $("wallet-balance").textContent += " · FROZEN";
  $("wallet-history").innerHTML = rows.length ? rows.map(item => {
    const sent = item.direction === "SENT";
    return `<tr><td>#${item.id}</td><td>${safe(item.reference)}</td><td><span class="role-pill">${safe(item.direction)}</span></td><td>${safe(item.counterparty)}</td><td>${safe(date(item.created_at))}</td><td class="amount-cell ${sent ? "wallet-debit" : "wallet-credit"}">${sent ? "−" : "+"}KES ${money(item.amount)}</td><td>${safe(item.status)}</td><td><button type="button" class="mini-action" data-wallet-receipt="${item.id}">Receipt</button></td></tr>`;
  }).join("") : '<tr><td colspan="8" class="empty-state">No wallet transfers yet.</td></tr>';
}
function renderWalletLimits(limits) {
  if (!limits) return;
  $("wallet-limit-summary").textContent = `Transfer limits: KES ${money(limits.per_transfer_limit)} per transfer · KES ${money(limits.daily_limit)} daily · KES ${money(limits.weekly_limit)} weekly.`;
  $("wallet-amount").max = String(limits.per_transfer_limit);
}
function renderWalletDisputes(rows) {
  $("wallet-disputes").innerHTML = rows.length ? rows.map(d => `<tr><td>${safe(d.reference)}</td><td>${safe(d.reason.replaceAll("_"," "))}</td><td><span class="role-pill">${safe(d.status)}</span></td><td>${safe(date(d.created_at))}</td><td>${safe(d.admin_note || "—")}</td></tr>`).join("") : '<tr><td colspan="5" class="empty-state">No disputes submitted.</td></tr>';
}
function renderSecurityActivity(rows) {
  const labels = { LOGIN_SUCCESS:"Successful sign-in", LOGIN_FAILED:"Unsuccessful sign-in", LOGIN_MFA_FAILED:"Failed authenticator check", PASSWORD_CHANGED:"Password changed" };
  $("security-activity-list").innerHTML = rows.length ? rows.map(item => {
    const failed = item.event_type === "LOGIN_FAILED" || item.event_type === "LOGIN_MFA_FAILED";
    return `<article class="session-item"><div><strong>${safe(labels[item.event_type] || item.event_type.replaceAll("_"," "))}</strong><small>${safe(item.ip_address || "IP unavailable")} · ${safe(date(item.created_at))}</small></div><span class="role-pill">${failed ? "REVIEW" : "RECORDED"}</span></article>`;
  }).join("") : '<p class="empty-state">No sign-in activity has been recorded yet.</p>';
}
function renderWalletSessions(rows) {
  $("wallet-sessions").innerHTML = rows.length ? rows.map(session => `<article class="session-item"><div><strong>${safe(session.user_agent || "Unknown device")}</strong><small>${safe(session.ip_address)} · Last active ${safe(date(session.last_seen_at))}</small><span class="role-pill">${session.current ? "THIS DEVICE" : session.revoked ? "REVOKED" : "ACTIVE"}</span></div>${session.revoked ? "" : session.current ? "<span class=\"role-pill\">Manage with sign out</span>" : `<button class="mini-action reject" type="button" data-session-revoke="${safe(session.id)}">Revoke</button>`}</article>`).join("") : '<p class="empty-state">No device sessions recorded yet. Sign in again after this update to register this device.</p>';
}
async function printWalletReceipt(id) {
  try {
    const receipt = await api(`/api/v1/wallet/transfers/${id}/receipt`);
    const popup = window.open("", "_blank", "width=620,height=720");
    if (!popup) { notice("Allow pop-ups to print or save your receipt."); return; }
    popup.document.write(`<!doctype html><html><head><title>Cardspace receipt ${safe(receipt.reference)}</title><style>body{font:15px Arial,sans-serif;max-width:560px;margin:40px auto;padding:24px;color:#172033}h1{font-size:24px}p{display:flex;justify-content:space-between;border-bottom:1px solid #ddd;padding:12px 0}small{color:#68758a}@media print{button{display:none}}</style></head><body><h1>Cardspace</h1><small>Internal wallet transfer receipt</small><p><span>Reference</span><strong>${safe(receipt.reference)}</strong></p><p><span>Direction</span><strong>${safe(receipt.direction)}</strong></p><p><span>Amount</span><strong>KES ${money(receipt.amount)}</strong></p><p><span>Counterparty</span><strong>${safe(receipt.counterparty)}</strong></p><p><span>Memo</span><strong>${safe(receipt.memo || "—")}</strong></p><p><span>Status</span><strong>${safe(receipt.status)}</strong></p><p><span>Date</span><strong>${safe(date(receipt.created_at))}</strong></p><button onclick="window.print()">Print / Save as PDF</button></body></html>`);
    popup.document.close();
  } catch (error) { notice(error.message); }
}
function localDateInput(value) {
  const year = value.getFullYear();
  const month = String(value.getMonth() + 1).padStart(2, "0");
  const day = String(value.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}
async function loadWalletStatement() {
  const from = $("wallet-statement-from").value;
  const to = $("wallet-statement-to").value;
  if (!from || !to) { notice("Choose both statement dates."); return; }
  const button = $("wallet-statement-run");
  button.disabled = true;
  try {
    const statement = await api(`/api/v1/wallet/statements?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    state.walletStatement = statement;
    $("wallet-statement-opening").textContent = `KES ${money(statement.opening_balance)}`;
    $("wallet-statement-sent").textContent = `KES ${money(statement.total_sent)}`;
    $("wallet-statement-received").textContent = `KES ${money(statement.total_received)}`;
    $("wallet-statement-closing").textContent = `KES ${money(statement.closing_balance)}`;
    $("wallet-statement-rows").innerHTML = statement.transactions.length ? statement.transactions.map(item => {
      const sent = item.direction === "SENT";
      return `<tr><td>${safe(date(item.created_at))}</td><td>${safe(item.reference)}</td><td><span class="role-pill">${safe(item.direction)}</span></td><td>${safe(item.counterparty)}</td><td>${safe(item.memo || "—")}</td><td class="amount-cell ${sent ? "wallet-debit" : "wallet-credit"}">${sent ? "−" : "+"}KES ${money(item.amount)}</td></tr>`;
    }).join("") : '<tr><td colspan="6" class="empty-state">No posted transfers in this period.</td></tr>';
    $("wallet-statement-note").textContent = `Statement: ${from} to ${to}. ${statement.transactions.length} transactions shown (maximum 5,000).`;
    $("wallet-statement-export").disabled = statement.transactions.length === 0;
    notice("Wallet statement generated.");
  } catch (error) {
    state.walletStatement = null;
    $("wallet-statement-export").disabled = true;
    notice(error.message);
  } finally { button.disabled = false; }
}
function exportWalletStatementCSV() {
  const statement = state.walletStatement;
  if (!statement) return;
  const quoteText = value => {
    let text = String(value ?? "");
    if (/^[\t\r ]*[=+@-]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  };
  const lines = [
    [quoteText("Cardspace wallet statement"), quoteText(statement.from + " to " + statement.to)],
    [quoteText("Opening balance (KES)"), statement.opening_balance],
    [quoteText("Total sent (KES)"), statement.total_sent],
    [quoteText("Total received (KES)"), statement.total_received],
    [quoteText("Closing balance (KES)"), statement.closing_balance],
    [],
    ["Date","Reference","Direction","Other account","Memo","Amount (KES)","Status"].map(quoteText)
  ];
  for (const item of statement.transactions) {
    const signed = item.direction === "SENT" ? -Number(item.amount) : Number(item.amount);
    lines.push([item.created_at,item.reference,item.direction,item.counterparty,item.memo].map(quoteText).concat([signed,quoteText(item.status)]));
  }
  const csv = "\uFEFF" + lines.map(row => row.join(",")).join("\r\n");
  const blob = new Blob([csv], {type:"text/csv;charset=utf-8"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = `cardspace-wallet-statement-${statement.from}-to-${statement.to}.csv`;
  document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
}
async function refreshWallet() {
  const [wallet, rows, limits, disputes] = await Promise.all([api("/api/v1/wallet"), api("/api/v1/wallet/transfers"), api("/api/v1/wallet/limits"), api("/api/v1/wallet/disputes")]);
  state.wallet = wallet; state.walletHistory = rows; state.walletLimits = limits; state.walletDisputes = disputes; renderWallet(wallet, rows); renderWalletLimits(limits); renderWalletDisputes(disputes);
}

function cardspacePaymentPayload(email) {
  return `cardspace://pay?recipient=${encodeURIComponent(email)}`;
}
function showMyPaymentQR() {
  if (!state.user?.email) { notice("Your account details are not ready yet."); return; }
  const display = $("wallet-qr-display");
  display.hidden = false;
  $("wallet-qr-email").textContent = state.user.email;
  const target = $("wallet-qr-code");
  target.innerHTML = "";
  if (typeof QRCode !== "function") {
    target.textContent = "QR generator unavailable. Refresh the page and try again.";
    notice("Could not load the QR generator. Check your internet connection and retry.");
    return;
  }
  new QRCode(target, { text:cardspacePaymentPayload(state.user.email), width:220, height:220, correctLevel:QRCode.CorrectLevel.M });
}
function stopWalletQRScanner() {
  if (state.walletQRStream) state.walletQRStream.getTracks().forEach(track => track.stop());
  state.walletQRStream = null;
  $("wallet-qr-video").srcObject = null;
  $("wallet-qr-scanner").hidden = true;
}
function applyScannedPaymentQR(rawValue) {
  try {
    const parsed = new URL(rawValue);
    if (parsed.protocol !== "cardspace:" || parsed.hostname !== "pay") throw new Error("not a Cardspace payment QR");
    const recipient = (parsed.searchParams.get("recipient") || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient)) throw new Error("invalid recipient");
    $("wallet-recipient").value = recipient;
    stopWalletQRScanner();
    $("wallet-amount").focus();
    $("wallet-amount").scrollIntoView({ behavior:"smooth", block:"center" });
    notice(`Recipient loaded: ${recipient}. Enter the amount and review it before sending.`);
  } catch (error) {
    notice("That QR code is not a valid Cardspace payment code. Scan a Cardspace user's QR.");
  }
}
async function startWalletQRScanner() {
  if (!("BarcodeDetector" in window) || !navigator.mediaDevices?.getUserMedia) {
    notice("QR camera scanning is not supported in this browser. Use your phone camera to read the Cardspace QR, then enter the displayed email, username or phone number in Recipient.");
    return;
  }
  try {
    const detector = new BarcodeDetector({ formats:["qr_code"] });
    state.walletQRStream = await navigator.mediaDevices.getUserMedia({ video:{ facingMode:{ ideal:"environment" } }, audio:false });
    const video = $("wallet-qr-video");
    video.srcObject = state.walletQRStream;
    $("wallet-qr-scanner").hidden = false;
    await video.play();
    const scanFrame = async () => {
      if (!state.walletQRStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length) { applyScannedPaymentQR(codes[0].rawValue); return; }
      } catch (error) { console.warn("QR scan frame failed:", error); }
      if (state.walletQRStream) requestAnimationFrame(scanFrame);
    };
    requestAnimationFrame(scanFrame);
  } catch (error) {
    stopWalletQRScanner();
    notice("Camera access failed. Allow camera permission and try again.");
  }
}
function renderSpendingTrend(rows) {
  const container = $("spending-trend");
  const total = rows.reduce((sum, item) => sum + Number(item.amount || 0), 0);
  $("trend-total").textContent = money(total);
  const max = Math.max(1, ...rows.map(item => Number(item.amount || 0)));
  container.innerHTML = rows.map(item => {
    const amount = Number(item.amount || 0);
    const height = Math.max(5, Math.round((amount / max) * 100));
    return `<div class="trend-day" title="${safe(item.label)}: ${safe(money(amount))}">
      <strong>${safe(money(amount))}</strong>
      <div class="trend-track"><span style="height:${height}%"></span></div>
      <small>${safe(item.label)}</small>
    </div>`;
  }).join("");
}

async function setupAuthenticator() {
  try {
    const result = await api("/api/v1/auth/mfa/setup", { method:"POST", body:"{}" });
    $("mfa-secret").textContent = result.secret;
    $("mfa-uri").value = result.otpauth_url;
    $("mfa-setup-details").hidden = false;
    notice("Add the secret to your authenticator app, then enter its current code below.");
  } catch (error) { notice(error.message); }
}
function finishMFAChange(message) {
  state.token = "";
  state.user = null;
  state.mfaChallenge = false;
  sessionStorage.removeItem("cardspace_token");
  showAuth();
  authMode();
  notice(message, "auth-notice");
}
function renderSpendingReport(report) {
  $("report-total").textContent = money(report.total_amount);
  $("report-count").textContent = Number(report.transaction_count || 0).toLocaleString();
  $("report-by-card").innerHTML = report.by_card.length ? report.by_card.map(item =>
    `<tr><td>${safe(item.card_label)}<br><small>${safe(item.card_no)}</small></td><td>${money(item.transaction_count)}</td><td class="amount-cell">${money(item.total_amount)}</td></tr>`
  ).join("") : '<tr><td colspan="3" class="empty-state">No cards found for this account.</td></tr>';
  $("report-by-day").innerHTML = report.by_day.length ? report.by_day.map(item =>
    `<tr><td>${safe(item.date)}</td><td>${money(item.transaction_count)}</td><td class="amount-cell">${money(item.total_amount)}</td></tr>`
  ).join("") : '<tr><td colspan="3" class="empty-state">No daily activity in this period.</td></tr>';
}
async function loadSpendingReport() {
  const from = $("report-from").value;
  const to = $("report-to").value;
  if (!from || !to) { notice("Choose both report dates."); return; }
  try {
    const report = await api("/api/v1/transactions/report?" + new URLSearchParams({ from, to }));
    renderSpendingReport(report);
    notice(`Report loaded for ${from} to ${to}.`);
  } catch (error) { notice(error.message); }
}
function initializeReportDates() {
  const today = new Date();
  const start = new Date(today);
  start.setDate(start.getDate() - 29);
  const inputDate = value => `${value.getFullYear()}-${String(value.getMonth()+1).padStart(2,"0")}-${String(value.getDate()).padStart(2,"0")}`;
  $("report-from").value = inputDate(start);
  $("report-to").value = inputDate(today);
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
  $("transactions-list").innerHTML = rows.length ? rows.map(tx => `<tr><td><button class="transaction-open" type="button" data-transaction-id="${tx.id}">${safe(tx.description)}</button></td><td>${safe(cards.get(tx.card_id) || "Card")}</td><td>${safe(date(tx.date_created))}</td><td class="amount-cell">${money(tx.amount)}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No transactions found.</td></tr>';
  $("export-transactions").disabled = rows.length === 0;
}
async function loadTransactions() {
  const params = new URLSearchParams();
  const keyword = $("transaction-search").value.trim();
  const from = $("transaction-from").value;
  const to = $("transaction-to").value;
  if (keyword) params.set("keyword", keyword);
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  const query = params.toString();
  const rows = await api("/api/v1/transactions" + (query ? "?" + query : ""));
  state.transactions = rows;
  renderTransactions(rows);
}
async function showTransactionDetails(id) {
  try {
    const item = await api(`/api/v1/transactions/${encodeURIComponent(id)}`);
    $("detail-description").textContent = item.description;
    $("detail-card").textContent = item.card_label + " · " + item.card_no;
    $("detail-amount").textContent = money(item.amount);
    $("detail-date").textContent = date(item.date_created);
    $("detail-id").textContent = "#" + item.id;
    $("transaction-dialog").showModal();
  } catch (error) { notice(error.message); }
}
function exportTransactionsCSV() {
  if (!state.transactions.length) { notice("There are no transactions to export."); return; }
  const cards = new Map(state.cards.map(card => [card.id, card.label]));
  const quote = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  const rows = [
    ["Date", "Description", "Card", "Amount"],
    ...state.transactions.map(tx => [tx.date_created, tx.description, cards.get(tx.card_id) || "Card", tx.amount])
  ];
  const csv = "\uFEFF" + rows.map(row => row.map(quote).join(",")).join("\r\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cardspace-transactions-${new Date().toISOString().slice(0,10)}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  notice(`Exported ${state.transactions.length} transaction(s) to CSV.`);
}
function renderMyApprovals(rows) {
  const cards = new Map(state.cards.map(card => [card.id, card.label]));
  $("my-approvals").innerHTML = rows.length ? rows.map(item => `<tr><td>${safe(item.description)}</td><td>${safe(cards.get(item.card_id) || "Card")}</td><td>${money(item.amount)}</td><td><span class="role-pill">${safe(item.status)}</span></td><td>${safe(item.review_note || "—")}</td></tr>`).join("") : '<tr><td colspan="5" class="empty-state">No approval requests yet.</td></tr>';
}
function renderTransactionCardOptions() {
  const active = state.cards.filter(card => card.status === "ACTIVE");
  $("transaction-card").innerHTML = active.length ? active.map(card => `<option value="${card.id}">${safe(card.label)} · ${safe(card.card_no)}</option>`).join("") : '<option value="">No active cards — activate a card first</option>';
  $("show-transaction-form").disabled = active.length === 0;
}
async function refresh() { try { notice(""); await loadDashboard(); } catch (error) { notice(error.message); if (/token|unauthor/i.test(error.message)) signOut(); } }

async function loadAdminDashboard() {
  const [users, approvals, risks, audit, metrics, securityEvents, walletRisks, walletDisputes, reconciliation] = await Promise.all([
    api("/api/v1/admin/users"), api("/api/v1/admin/approvals"),
    api("/api/v1/admin/risk-alerts"), api("/api/v1/admin/audit-logs"),
    api("/api/v1/admin/metrics"), api("/api/v1/admin/security-events"),
    api("/api/v1/admin/wallet/risk-events"), api("/api/v1/admin/wallet/disputes"), api("/api/v1/admin/wallet/reconciliation")
  ]);
  $("metric-users").textContent = metrics.registered_users ?? 0;
  $("metric-cards").textContent = metrics.cards ?? 0;
  $("metric-transactions").textContent = metrics.transactions ?? 0;
  $("metric-risks").textContent = metrics.open_risk_alerts ?? 0;
  $("admin-security-events").innerHTML = securityEvents.length ? securityEvents.map(e => "<tr><td><span class=\"role-pill\">" + safe(e.event_type) + "</span></td><td>" + safe(e.email) + "</td><td>" + safe(e.ip_address) + "</td><td>" + safe(date(e.created_at)) + "</td></tr>").join("") : '<tr><td colspan="4" class="empty-state">No sign-in events recorded.</td></tr>';
  $("admin-users").innerHTML = users.length ? users.map(u => `<tr><td>#${u.id}</td><td>${safe(u.email)}</td><td><span class="role-pill">${safe(u.role)}</span></td><td><select data-user-role="${u.id}" aria-label="Role for ${safe(u.email)}"><option value="USER" ${u.role === "USER" ? "selected" : ""}>USER</option><option value="ADMIN" ${u.role === "ADMIN" ? "selected" : ""}>ADMIN</option></select></td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No users found.</td></tr>';
  $("admin-approvals").innerHTML = approvals.length ? approvals.map(a => `<tr><td>#${a.id} · User ${a.user_id}<br><small>${safe(a.description)}</small></td><td>${money(a.amount)}</td><td><span class="role-pill">${safe(a.status)}</span></td><td>${a.status === "PENDING" ? `<div class="admin-actions"><button class="mini-action approve" data-approval="approve" data-id="${a.id}">Approve</button><button class="mini-action reject" data-approval="reject" data-id="${a.id}">Reject</button></div>` : "—"}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No approval requests.</td></tr>';
  $("admin-risks").innerHTML = risks.length ? risks.map(r => `<tr><td>${safe(r.message)}<br><small>User ${r.user_id} · Card ${r.card_id}</small></td><td><span class="severity ${safe(r.severity.toLowerCase())}">${safe(r.severity)}</span></td><td>${safe(r.status)}</td><td>${r.status === "OPEN" ? `<div class="admin-actions"><button class="mini-action" data-risk="REVIEWED" data-id="${r.id}">Reviewed</button><button class="mini-action reject" data-risk="DISMISSED" data-id="${r.id}">Dismiss</button></div>` : "—"}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No risk alerts.</td></tr>';
  $("admin-audit").innerHTML = audit.length ? audit.map(a => `<tr><td>${safe(a.action)}</td><td>${safe(a.entity_type)} #${a.entity_id}</td><td>${a.actor_user_id ?? "System"}</td><td>${safe(a.ip_address)}</td><td>${safe(date(a.created_at))}</td></tr>`).join("") : '<tr><td colspan="5" class="empty-state">No audit events yet.</td></tr>';
  $("admin-wallet-risks").innerHTML = walletRisks.length ? walletRisks.map(r => `<tr><td>${safe(r.email)}</td><td>${safe(r.event_type.replaceAll("_"," "))}<br><small>${safe(r.details)}</small></td><td><span class="severity ${safe(r.severity.toLowerCase())}">${safe(r.severity)}</span></td><td>${safe(date(r.created_at))}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No wallet risk signals.</td></tr>';
  $("admin-wallet-disputes").innerHTML = walletDisputes.length ? walletDisputes.map(d => `<tr><td>${safe(d.email)}<br><small>${safe(d.reference)}</small></td><td>${safe(d.reason.replaceAll("_"," "))}</td><td>${safe(d.status)}</td><td>${d.status === "OPEN" || d.status === "REVIEWING" ? `<button class="mini-action" data-wallet-dispute-review="${d.id}">Review</button>` : safe(d.admin_note || "—")}</td></tr>`).join("") : '<tr><td colspan="4" class="empty-state">No wallet disputes.</td></tr>';
  $("admin-wallet-reconciliation").textContent = reconciliation.status === "BALANCED" ? `Balanced: ${reconciliation.posted_transfers} posted transfers and ${reconciliation.ledger_entries} ledger entries.` : `Attention: ${reconciliation.issue_count} ledger inconsistencies found across ${reconciliation.posted_transfers} transfers.`;
}

async function signOut() { try { if (state.token) await api("/api/v1/auth/logout", { method:"POST" }); } catch (error) { console.warn("Server sign-out could not be confirmed:", error.message); } finally { state.token = ""; sessionStorage.removeItem("cardspace_token"); state.user = null; state.mfaChallenge = false; showAuth(); authMode(); } }
$("wallet-show-qr").addEventListener("click", showMyPaymentQR);
$("wallet-history").addEventListener("click", async event => { const button = event.target.closest("[data-wallet-receipt]"); if (button) await printWalletReceipt(button.dataset.walletReceipt); });
$("wallet-sessions").addEventListener("click", async event => { const button = event.target.closest("[data-session-revoke]"); if (!button) return; if (!confirm("Revoke this device session?")) return; try { await api(`/api/v1/wallet/sessions/${encodeURIComponent(button.dataset.sessionRevoke)}`, {method:"DELETE"}); const sessions=await api("/api/v1/wallet/sessions"); state.walletSessions=sessions; renderWalletSessions(sessions); notice("Device session revoked."); } catch(error) { notice(error.message); } });
$("sessions-refresh").addEventListener("click", async () => { try { const sessions=await api("/api/v1/wallet/sessions"); state.walletSessions=sessions; renderWalletSessions(sessions); } catch(error) { notice(error.message); } });
$("wallet-dispute-form").addEventListener("submit", async event => { event.preventDefault(); try { const result=await api("/api/v1/wallet/disputes",{method:"POST",body:JSON.stringify({transfer_id:Number($("wallet-dispute-transfer").value),reason:$("wallet-dispute-reason").value,details:$("wallet-dispute-details").value.trim()})}); $("wallet-dispute-form").reset(); await refreshWallet(); notice(result.message || "Dispute submitted."); } catch(error) { notice(error.message); } });
$("notification-toggle").addEventListener("click", async () => { const panel = $("notifications-panel"); panel.hidden = !panel.hidden; if (!panel.hidden) { try { await refreshNotifications(); } catch (error) { notice(error.message); } } });
$("notifications-mark-all").addEventListener("click", async () => { try { await api("/api/v1/notifications/read-all", {method:"POST"}); await refreshNotifications(); } catch (error) { notice(error.message); } });
$("notifications-list").addEventListener("click", async event => { const button = event.target.closest("[data-notification-read]"); if (!button) return; try { await api(`/api/v1/notifications/${button.dataset.notificationRead}/read`, {method:"POST"}); await refreshNotifications(); } catch (error) { notice(error.message); } });
$("wallet-pin-form").addEventListener("submit", async event => { event.preventDefault(); const pin = $("wallet-pin-new").value; if (pin !== $("wallet-pin-confirm").value) { notice("The new PINs do not match."); return; } try { await api("/api/v1/wallet/pin", {method:"PUT",body:JSON.stringify({pin,current_pin:$("wallet-pin-current").value.trim()})}); state.hasWalletPIN = true; $("wallet-pin-form").reset(); updatePINStatus(); notice("Transaction PIN saved. You can now authorize wallet transfers."); } catch (error) { notice(error.message); } });
$("wallet-scan-qr").addEventListener("click", startWalletQRScanner);
$("wallet-stop-scan").addEventListener("click", stopWalletQRScanner);
document.addEventListener("visibilitychange", () => { if (document.hidden) stopWalletQRScanner(); });
$("wallet-statement-run").addEventListener("click", loadWalletStatement);
$("wallet-statement-export").addEventListener("click", exportWalletStatementCSV);
$("admin-wallet-reversal-form").addEventListener("submit", async event => {
  event.preventDefault();
  const id = $("admin-wallet-reversal-id").value;
  if (!confirm("Reverse this posted transfer? This creates an audited compensating transfer. It cannot be undone automatically, and the recipient must still have enough funds.")) return;
  try {
    const result = await api(`/api/v1/admin/wallet/transfers/${id}/reverse`, {method:"POST"});
    $("admin-wallet-reversal-form").reset();
    await loadAdminDashboard();
    notice(`Transfer reversed. New reference: ${result.reversal_reference}`);
  } catch (error) { notice(error.message); }
});
$("admin-wallet-reconcile").addEventListener("click", async () => { try { const result=await api("/api/v1/admin/wallet/reconciliation"); $("admin-wallet-reconciliation").textContent = result.status === "BALANCED" ? `Balanced: ${result.posted_transfers} posted transfers and ${result.ledger_entries} ledger entries.` : `Attention: ${result.issue_count} ledger inconsistencies found.`; } catch(error) { notice(error.message); } });
$("admin-wallet-freeze-form").addEventListener("submit", async event => { event.preventDefault(); const id=$("admin-wallet-user-id").value; const action=$("admin-wallet-freeze-action").value; try { await api(`/api/v1/admin/wallets/${id}/${action}`,{method:"PUT"}); notice(action === "freeze" ? "Wallet frozen." : "Wallet unfrozen."); } catch(error) { notice(error.message); } });
$("admin-wallet-limit-form").addEventListener("submit", async event => { event.preventDefault(); const id=$("admin-wallet-limit-user").value; try { await api(`/api/v1/admin/wallets/${id}/limits`,{method:"PUT",body:JSON.stringify({per_transfer_limit:Number($("admin-wallet-limit-transfer").value),daily_limit:Number($("admin-wallet-limit-daily").value),weekly_limit:Number($("admin-wallet-limit-weekly").value)})}); notice("Wallet limits updated."); } catch(error) { notice(error.message); } });
$("admin-wallet-disputes").addEventListener("click", async event => { const button=event.target.closest("[data-wallet-dispute-review]"); if (!button) return; const note=prompt("Add an investigation note (optional):") || ""; const status=prompt("Enter status: REVIEWING, RESOLVED or REJECTED","REVIEWING"); if (!status) return; try { await api(`/api/v1/admin/wallet/disputes/${button.dataset.walletDisputeReview}`,{method:"PUT",body:JSON.stringify({status,note})}); await loadAdminDashboard(); notice("Dispute status updated."); } catch(error) { notice(error.message); } });
$("wallet-refresh").addEventListener("click", async () => {
  try { await refreshWallet(); notice("Wallet refreshed."); }
  catch (error) { notice(error.message); }
});
$("wallet-profile-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const profile = await api("/api/v1/wallet/profile", { method:"PUT", body:JSON.stringify({ username:$("wallet-username").value.trim(), phone_number:$("wallet-phone").value.trim() }) });
    $("wallet-username").value = profile.username || ""; $("wallet-phone").value = profile.phone_number || "";
    notice("Your Cardspace payment details have been saved.");
  } catch (error) { notice(error.message); }
});
$("wallet-send-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const recipient = $("wallet-recipient").value.trim();
  const amount = Number($("wallet-amount").value);
  if (!confirm(`Send KES ${money(amount)} to ${recipient}? This is an internal Cardspace wallet transfer.`)) return;
  const button = $("wallet-send-button");
  button.disabled = true;
  try {
    const requestKey = (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function")
      ? globalThis.crypto.randomUUID() : "wallet-" + Date.now() + "-" + Math.random().toString(36).slice(2);
    const result = await api("/api/v1/wallet/transfers", {
      method:"POST",
      headers:{"Idempotency-Key":requestKey},
      body:JSON.stringify({
        recipient_identifier:$("wallet-recipient").value.trim(),
        amount:Number($("wallet-amount").value),
        memo:$("wallet-memo").value.trim(),
        pin:$("wallet-pin").value.trim()
      })
    });
    $("wallet-send-form").reset();
    notice(`Transfer ${result.reference} completed.`);
    await refreshWallet();
    await refreshNotifications();
  } catch (error) { notice(error.message); }
  finally { button.disabled = false; }
});

$("switch-auth").addEventListener("click", () => { state.register = !state.register; state.mfaChallenge = false; $("auth-mfa-code").value = ""; notice("", "auth-notice"); authMode(); });

// Navigation is wired once, independently of the sign-in/register toggle.
const mobileNavigation = document.querySelector(".mobile-navigation");
const navigationSummary = mobileNavigation?.querySelector("summary");
const navigationLinks = [...document.querySelectorAll(".mobile-navigation .nav-link")];
function closeNavigation() { if (mobileNavigation) mobileNavigation.open = false; }
function syncNavigationState() {
  if (!navigationSummary || !mobileNavigation) return;
  const expanded = mobileNavigation.open;
  navigationSummary.setAttribute("aria-expanded", String(expanded));
  navigationSummary.setAttribute("aria-label", expanded ? "Close navigation" : "Open navigation");
}
mobileNavigation?.addEventListener("toggle", syncNavigationState);
navigationLinks.forEach(link => link.addEventListener("click", () => {
  navigationLinks.forEach(item => item.classList.toggle("active", item === link));
  closeNavigation();
  syncNavigationState();
}));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && mobileNavigation?.open) { closeNavigation(); navigationSummary?.focus(); }
});
document.addEventListener("click", event => {
  if (mobileNavigation?.open && !mobileNavigation.contains(event.target)) { closeNavigation(); syncNavigationState(); }
});
syncNavigationState();
$("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault(); notice("", "auth-notice"); $("auth-submit").disabled = true;
  try {
    const body = { email: $("auth-email").value.trim(), password: $("auth-password").value };
    if (state.mfaChallenge) body.mfa_code = $("auth-mfa-code").value.trim();
    const result = await api(state.register ? "/api/v1/auth/register" : "/api/v1/auth/login", { method: "POST", body: JSON.stringify(body) });
    if (result.mfa_required) {
      state.mfaChallenge = true;
      authMode();
      notice("Enter the six-digit code from your authenticator app.", "auth-notice");
      $("auth-mfa-code").focus();
      return;
    }
    state.mfaChallenge = false;
    state.token = result.access_token; sessionStorage.setItem("cardspace_token", state.token); showApp(); await refresh();
  } catch (error) { notice(error.message, "auth-notice"); }
  finally { $("auth-submit").disabled = false; }
});
$("change-password-form").addEventListener("submit", async event => {
  event.preventDefault();
  const currentPassword = $("change-current-password").value;
  const newPassword = $("change-new-password").value;
  if (newPassword !== $("change-confirm-password").value) { notice("The new passwords do not match."); return; }
  const button = $("change-password-button"); button.disabled = true;
  try {
    const result = await api("/api/v1/auth/password/change", {method:"POST",body:JSON.stringify({current_password:currentPassword,new_password:newPassword})});
    state.token = ""; sessionStorage.removeItem("cardspace_token"); state.mfaChallenge = false;
    $("change-password-form").reset(); showAuth(); authMode();
    $("auth-email").value = $("profile-email").textContent || "";
    notice(result.message || "Password changed. Sign in again.", "auth-notice");
  } catch (error) { notice(error.message); }
  finally { button.disabled = false; }
});
$("security-activity-refresh").addEventListener("click", async () => {
  try { const rows = await api("/api/v1/auth/activity"); state.securityActivity = rows; renderSecurityActivity(rows); notice("Account security activity refreshed."); }
  catch (error) { notice(error.message); }
});
$("sign-out").addEventListener("click", signOut);
$("refresh").addEventListener("click", refresh);
$("run-report").addEventListener("click", loadSpendingReport);
$("mfa-setup-button").addEventListener("click", setupAuthenticator);
$("mfa-enable-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/v1/auth/mfa/enable", { method:"POST", body:JSON.stringify({ code:$("mfa-enable-code").value.trim() }) });
    finishMFAChange("Two-step verification enabled. Sign in again with your authenticator code.");
  } catch (error) { notice(error.message); }
});
$("mfa-disable-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/v1/auth/mfa/disable", { method:"POST", body:JSON.stringify({ password:$("mfa-disable-password").value, code:$("mfa-disable-code").value.trim() }) });
    finishMFAChange("Two-step verification disabled. Sign in again.");
  } catch (error) { notice(error.message); }
});
$("approval-refresh").addEventListener("click", async () => { try { const rows = await api("/api/v1/approvals"); state.approvals = rows; renderMyApprovals(rows); notice("Approval requests refreshed."); } catch (error) { notice(error.message); } });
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
$("export-transactions").addEventListener("click", exportTransactionsCSV);
$("cancel-transaction").addEventListener("click", () => { $("transaction-form").reset(); $("transaction-form").hidden = true; });
$("transaction-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    if (!state.transactionRequestKey) state.transactionRequestKey = (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") ? globalThis.crypto.randomUUID() : "cs-" + Date.now() + "-" + Math.random().toString(36).slice(2);
    const requestKey = state.transactionRequestKey;
    const result = await api("/api/v1/transactions", { method:"POST", headers:{"Idempotency-Key":requestKey}, body:JSON.stringify({ card_id:Number($("transaction-card").value), amount:Number($("transaction-amount").value), description:$("transaction-description").value.trim() }) });
    state.transactionRequestKey = null;
    $("transaction-form").reset(); $("transaction-form").hidden = true;
    notice(result?.status === "PENDING" ? "Spending limit reached. Your request was sent for administrator approval." : "Transaction recorded."); await refresh();
  } catch(error) { notice(error.message); }
});
const scheduleTransactionLoad = () => {
  clearTimeout(state.searchTimer);
  state.searchTimer = setTimeout(async () => {
    try { await loadTransactions(); }
    catch(error) { notice(error.message); }
  }, 250);
};
$("transaction-search").addEventListener("input", scheduleTransactionLoad);
$("transaction-from").addEventListener("change", scheduleTransactionLoad);
$("transaction-to").addEventListener("change", scheduleTransactionLoad);
$("clear-transaction-filters").addEventListener("click", () => {
  $("transaction-search").value = "";
  $("transaction-from").value = "";
  $("transaction-to").value = "";
  loadTransactions().catch(error => notice(error.message));
});
$("transactions-list").addEventListener("click", event => {
  const button = event.target.closest("button[data-transaction-id]");
  if (button) showTransactionDetails(button.dataset.transactionId);
});
$("close-transaction-dialog").addEventListener("click", () => $("transaction-dialog").close());

$("admin-refresh").addEventListener("click", async () => { try { await loadAdminDashboard(); notice("Administration data refreshed."); } catch (error) { notice(error.message); } });
$("admin-users").addEventListener("change", async (event) => {
  const select = event.target.closest("select[data-user-role]"); if (!select) return;
  try { await api(`/api/v1/admin/users/${select.dataset.userRole}/role`, { method:"PUT", body:JSON.stringify({ role:select.value }) }); notice("User role updated."); await loadAdminDashboard(); }
  catch(error) { notice(error.message); await loadAdminDashboard(); }
});
$("admin-limit-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api(`/api/v1/admin/cards/${Number($("limit-card-id").value)}/limit`, { method:"PUT", body:JSON.stringify({ limit_amount:Number($("limit-amount").value), period:$("limit-period").value }) });
    $("admin-limit-form").reset(); notice("Card spending limit saved.");
  } catch(error) { notice(error.message); }
});
$("admin-approvals").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-approval]"); if (!button) return;
  const note = prompt("Optional review note:") || "";
  try { await api(`/api/v1/admin/approvals/${button.dataset.id}/${button.dataset.approval}`, { method:"POST", body:JSON.stringify({ note }) }); notice(`Approval request ${button.dataset.approval}d.`); await loadAdminDashboard(); }
  catch(error) { notice(error.message); }
});
$("admin-risks").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-risk]"); if (!button) return;
  try { await api(`/api/v1/admin/risk-alerts/${button.dataset.id}`, { method:"PUT", body:JSON.stringify({ status:button.dataset.risk }) }); notice("Risk alert updated."); await loadAdminDashboard(); }
  catch(error) { notice(error.message); }
});

initializeReportDates();
authMode();
if (state.token) { showApp(); refresh(); } else showAuth();