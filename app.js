/* ==========================================================
  Cafe ERP V2 (Vanilla JS + LocalStorage)
  Features:
   - Products + Barcode + Categories
   - Inventory Ledger (IN/OUT/ADJ) -> Strong stock accounting
   - Customers (phone, points, balance)
   - Suppliers
   - Purchases: PO -> GRN -> Purchase Invoice
   - Sales Invoices: discount + VAT + payment methods + tax info in print
   - Returns: refund + stock back
   - Reports: today/week/month/custom + top products + profit + burn rate
   - POS fast screen + search + shortcuts + barcode scan
   - Data protection: auto backup + multi-tab lock + storage sync
   - Optional encryption (AES-GCM) for storage
========================================================== */

/* -------------------- Helpers -------------------- */
const $  = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function escapeHtml(str){
  return String(str ?? "")
    .replaceAll("&","&amp;")
    .replaceAll("<","&lt;")
    .replaceAll(">","&gt;")
    .replaceAll('"',"&quot;")
    .replaceAll("'","&#039;");
}
function escapeAttr(str){ return escapeHtml(str).replaceAll("\n"," "); }

function uid(prefix="id"){
  return `${prefix}_${Math.random().toString(16).slice(2)}_${Date.now()}`;
}
function nowISO(){ return new Date().toISOString(); }

function ymd(d=new Date()){
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,"0");
  const day = String(d.getDate()).padStart(2,"0");
  return `${y}-${m}-${day}`;
}
function sameDay(iso, ymdStr){ return (iso || "").slice(0,10) === ymdStr; }

function formatDateTime(iso){
  if(!iso) return "-";
  const d = new Date(iso);
  return d.toLocaleString("ar-EG", { year:"numeric", month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit" });
}
function formatTime(iso){
  if(!iso) return "-";
  const d = new Date(iso);
  return d.toLocaleString("ar-EG", { hour:"2-digit", minute:"2-digit" });
}

/* -------------------- Storage + Optional Encryption -------------------- */
const STORAGE_KEY_V2 = "cafe_erp_v2";
const BACKUP_PREFIX  = "cafe_erp_v2_backup_";

// In-memory passphrase (not stored)
let __passphrase = "";

async function deriveKey(passphrase, saltBytes){
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw", enc.encode(passphrase), {name:"PBKDF2"}, false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {name:"PBKDF2", salt: saltBytes, iterations: 120000, hash:"SHA-256"},
    baseKey,
    {name:"AES-GCM", length: 256},
    false,
    ["encrypt","decrypt"]
  );
}

function b64FromBytes(bytes){
  let bin = "";
  bytes.forEach(b => bin += String.fromCharCode(b));
  return btoa(bin);
}
function bytesFromB64(b64){
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function encryptStateObject(obj, passphrase){
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv   = crypto.getRandomValues(new Uint8Array(12));
  const key  = await deriveKey(passphrase, salt);

  const plaintext = enc.encode(JSON.stringify(obj));
  const cipherbuf = await crypto.subtle.encrypt({name:"AES-GCM", iv}, key, plaintext);

  return {
    enc: 1,
    alg: "AES-GCM",
    salt: b64FromBytes(salt),
    iv: b64FromBytes(iv),
    data: b64FromBytes(new Uint8Array(cipherbuf))
  };
}

async function decryptStateObject(blob, passphrase){
  const dec = new TextDecoder();
  const salt = bytesFromB64(blob.salt);
  const iv   = bytesFromB64(blob.iv);
  const data = bytesFromB64(blob.data);
  const key  = await deriveKey(passphrase, salt);
  const plainbuf = await crypto.subtle.decrypt({name:"AES-GCM", iv}, key, data);
  return JSON.parse(dec.decode(new Uint8Array(plainbuf)));
}

function rawGet(key){ return localStorage.getItem(key); }
function rawSet(key, val){ localStorage.setItem(key, val); }

/* -------------------- Default State V2 -------------------- */
function defaultStateV2(){
  return {
    meta: { version: 2, createdAt: nowISO() },
    settings: {
      cafeName: "AK Cafe",
      taxNo: "0000000000",
      address: "الرياض - السعودية",
      phone: "05xxxxxxxx",
      vatRate: 0.15,
      currencyLabel: "ر.س",
      loyalty: { enabled: true, pointsPer10: 1 }, // كل 10 ر.س = 1 نقطة
      encryption: { enabled: false } // لو فعلتها لازم كلمة مرور
    },
    users: [
      { id: uid("u"), username: "admin", pin: "1234", role: "admin" },
      { id: uid("u"), username: "cashier", pin: "1111", role: "cashier" }
    ],
    session: { userId: null, tabId: null },

    products: [
      { id: uid("p"), name: "قهوة لاتيه", price: 18, cost: 7, barcode:"", category:"مشروبات", reorderLevel: 8 },
      { id: uid("p"), name: "كابتشينو", price: 16, cost: 6, barcode:"", category:"مشروبات", reorderLevel: 7 },
      { id: uid("p"), name: "شاي بالنعناع", price: 10, cost: 3, barcode:"", category:"مشروبات", reorderLevel: 10 },
      { id: uid("p"), name: "كيك شوكولاتة", price: 22, cost: 10, barcode:"", category:"حلويات", reorderLevel: 5 }
    ],

    customers: [
      { id: uid("c"), name:"عميل كاش", phone:"", points:0, balance:0 }
    ],
    suppliers: [],

    inventoryLedger: [
      // seed initial stock for demo
      // {id, createdAt, productId, type:"IN|OUT|ADJ", qty, refType, refId, note}
    ],

    salesInvoices: [],
    purchaseOrders: [],
    goodsReceipts: [],
    purchaseInvoices: [],
    returns: [],

    counters: { sale: 1000, po: 500, grn: 700, buy: 300, ret: 200 },
    audit: []
  };
}

/* -------------------- Migration from V1 -------------------- */
function migrateFromV1ToV2(s1){
  const s2 = defaultStateV2();
  const createdAt = s2.meta.createdAt;

  // products
  if(Array.isArray(s1.products)){
    s2.products = s1.products.map(p => ({
      id: p.id || uid("p"),
      name: p.name || "منتج",
      price: Number(p.price||0),
      cost: Number(p.cost||0),
      barcode: "",
      category: p.category || "",
      reorderLevel: Number(p.reorderLevel||0)
    }));

    // seed initial stock as IN to ledger using v1 stock
    for(const p of s1.products){
      const qty = Number(p.stock || 0);
      if(qty > 0){
        s2.inventoryLedger.unshift({
          id: uid("led"),
          createdAt,
          productId: p.id,
          type: "IN",
          qty,
          refType: "MIGRATION",
          refId: "v1",
          note: "ترحيل مخزون مبدئي من v1"
        });
      }
    }
  }

  // invoices -> salesInvoices + ledger OUT (already deducted in v1, but ledger must reflect OUT as well)
  if(Array.isArray(s1.invoices)){
    for(const inv of s1.invoices){
      const saleNo = inv.invoiceNo || (++s2.counters.sale);
      const id = inv.id || uid("sale");
      const invCreated = inv.createdAt || createdAt;

      const lines = (inv.lines||[]).map(l => ({
        productId: l.productId,
        name: l.name,
        price: Number(l.price||0),
        qty: Number(l.qty||0),
        total: Number(l.total||0)
      }));

      const subtotal = lines.reduce((a,c)=>a + (c.price*c.qty), 0);
      const vatRate = s2.settings.vatRate;
      const discount = 0;
      const vatAmount = (subtotal - discount) * vatRate;
      const total = (subtotal - discount) + vatAmount;

      s2.salesInvoices.unshift({
        id, saleNo,
        customerId: s2.customers[0].id,
        customerName: inv.customer || "عميل كاش",
        createdAt: invCreated,
        status: inv.status || "مدفوع",
        discount,
        vatRate,
        paymentMethod: "CASH",
        lines,
        subtotal,
        vatAmount,
        total
      });

      // OUT ledger for sales
      for(const line of lines){
        s2.inventoryLedger.unshift({
          id: uid("led"),
          createdAt: invCreated,
          productId: line.productId,
          type: "OUT",
          qty: line.qty,
          refType: "SALE",
          refId: id,
          note: `ترحيل بيع من v1 - فاتورة #${saleNo}`
        });
      }
    }
  }

  return s2;
}

/* -------------------- Load/Save State -------------------- */
let state = null;

async function loadState(){
  const raw = rawGet(STORAGE_KEY_V2);
  if(raw){
    // maybe encrypted blob or plain json
    let parsed = null;
    try{ parsed = JSON.parse(raw); } catch {}
    if(parsed && parsed.enc === 1){
      // need passphrase
      const pass = await ensurePassphrase("البيانات مشفّرة. أدخل كلمة المرور لفك التشفير:");
      __passphrase = pass;
      const dec = await decryptStateObject(parsed, pass);
      return dec;
    }
    return parsed;
  }

  // if v1 exists -> migrate
  const rawV1 = rawGet("cafe_erp_v1");
  if(rawV1){
    try{
      const s1 = JSON.parse(rawV1);
      const s2 = migrateFromV1ToV2(s1);
      await saveState(s2);
      return s2;
    }catch{}
  }

  const s2 = defaultStateV2();

  // seed demo stock IN
  const t = s2.meta.createdAt;
  for(const p of s2.products){
    s2.inventoryLedger.unshift({
      id: uid("led"),
      createdAt: t,
      productId: p.id,
      type: "IN",
      qty: 20,
      refType: "SEED",
      refId: "seed",
      note: "رصيد افتتاحي"
    });
  }

  await saveState(s2);
  return s2;
}

async function saveState(nextState){
  // auto backup daily
  autoBackupDaily(nextState);

  const encEnabled = !!nextState?.settings?.encryption?.enabled;
  if(encEnabled){
    const pass = __passphrase || await ensurePassphrase("فعّلت التشفير. أدخل كلمة مرور للحفظ:");
    __passphrase = pass;
    const blob = await encryptStateObject(nextState, pass);
    rawSet(STORAGE_KEY_V2, JSON.stringify(blob));
  }else{
    rawSet(STORAGE_KEY_V2, JSON.stringify(nextState));
  }
}

/* -------------------- Modal -------------------- */
const modal = $("#modal");
const modalTitle = $("#modalTitle");
const modalBody = $("#modalBody");

function hasModal(){ return !!modal && !!modalTitle && !!modalBody; }

function openModal(title, html){
  if(!hasModal()){
    // fallback
    alert(title);
    return;
  }
  modalTitle.textContent = title;
  modalBody.innerHTML = html;
  modal.classList.remove("hidden");
}
function closeModal(){
  if(!hasModal()) return;
  modal.classList.add("hidden");
  modalTitle.textContent = "";
  modalBody.innerHTML = "";
}

if(hasModal()){
  $("#modalClose")?.addEventListener("click", closeModal);
  modal.addEventListener("click", (e) => { if(e.target === modal) closeModal(); });
}

/* -------------------- Passphrase Prompt -------------------- */
async function ensurePassphrase(msg){
  if(!("crypto" in window) || !("subtle" in crypto)){
    alert("المتصفح لا يدعم WebCrypto — عطّل التشفير.");
    return "";
  }
  if(hasModal()){
    return new Promise((resolve) => {
      openModal("كلمة المرور", `
        <div class="form">
          <div class="field">
            <label>${escapeHtml(msg)}</label>
            <input id="pp" class="input" type="password" placeholder="••••••••" />
            <div class="muted small" style="margin-top:6px;">لن يتم حفظ كلمة المرور داخل التخزين.</div>
          </div>
          <div class="row">
            <button id="ppOk" class="btn primary grow">متابعة</button>
            <button id="ppCancel" class="btn danger">إلغاء</button>
          </div>
        </div>
      `);
      $("#ppCancel").onclick = () => { closeModal(); resolve(""); };
      $("#ppOk").onclick = () => {
        const v = ($("#pp").value || "").trim();
        if(!v){ alert("أدخل كلمة المرور."); return; }
        closeModal();
        resolve(v);
      };
      setTimeout(()=> $("#pp")?.focus(), 50);
    });
  }
  // fallback prompt
  const v = prompt(msg) || "";
  return v.trim();
}

/* -------------------- Audit -------------------- */
function audit(action, data){
  state.audit.unshift({
    id: uid("a"),
    createdAt: nowISO(),
    userId: state.session.userId,
    action,
    data
  });
}

/* -------------------- Currency -------------------- */
function formatCurrency(n){
  const x = Number(n || 0);
  const label = state?.settings?.currencyLabel || "ر.س";
  return `${x.toFixed(2)} ${label}`;
}

/* -------------------- Inventory Ledger Stock -------------------- */
function getStock(productId){
  let stock = 0;
  for(const m of state.inventoryLedger){
    if(m.productId !== productId) continue;
    if(m.type === "IN")  stock += Number(m.qty);
    if(m.type === "OUT") stock -= Number(m.qty);
    if(m.type === "ADJ") stock += Number(m.qty); // can be +/- qty
  }
  return stock;
}

function listProductsWithStock(){
  return state.products.map(p => ({...p, stock: getStock(p.id)}));
}

function lowStockList(){
  return listProductsWithStock().filter(p => p.stock <= Number(p.reorderLevel||0));
}

// Burn rate based on SALE OUT movements
function burnRate(productId, days=14){
  const from = Date.now() - days*24*60*60*1000;
  let sold = 0;
  for(const m of state.inventoryLedger){
    if(m.productId !== productId) continue;
    if(m.type !== "OUT") continue;
    if(m.refType !== "SALE") continue;
    const t = new Date(m.createdAt).getTime();
    if(t >= from) sold += Number(m.qty);
  }
  const perDay = sold / days;
  const stock = getStock(productId);
  const daysLeft = perDay > 0 ? (stock / perDay) : Infinity;
  return { sold, perDay, daysLeft, stock };
}

/* -------------------- Protection: backup + multi-tab lock + sync -------------------- */
function autoBackupDaily(s){
  const key = BACKUP_PREFIX + ymd();
  if(rawGet(key)) return;
  // store plain backup even if encrypted (to keep consistent, store current raw blob)
  rawSet(key, rawGet(STORAGE_KEY_V2) || JSON.stringify(s));
}

// Multi-tab lock (15 sec heartbeat)
const LOCK_KEY = "cafe_erp_v2_lock";
const TAB_ID = (crypto.randomUUID ? crypto.randomUUID() : uid("tab"));

function acquireLock(){
  const now = Date.now();
  try{
    const raw = rawGet(LOCK_KEY);
    if(raw){
      const lock = JSON.parse(raw);
      if(now - lock.ts < 15000 && lock.tabId !== TAB_ID){
        alert("النظام مفتوح في تبويب آخر. أغلق التبويب الآخر أولاً.");
        throw new Error("Locked");
      }
    }
    rawSet(LOCK_KEY, JSON.stringify({tabId: TAB_ID, ts: now}));
  }catch{}
}

setInterval(() => {
  try{ rawSet(LOCK_KEY, JSON.stringify({tabId: TAB_ID, ts: Date.now()})); }catch{}
}, 5000);

window.addEventListener("beforeunload", () => {
  try{
    const raw = rawGet(LOCK_KEY);
    if(!raw) return;
    const lock = JSON.parse(raw);
    if(lock.tabId === TAB_ID) localStorage.removeItem(LOCK_KEY);
  }catch{}
});

// Sync across tabs
window.addEventListener("storage", async (e) => {
  if(e.key === STORAGE_KEY_V2 && e.newValue){
    try{
      // reload state (handle encrypted)
      state = await loadState();
      renderAll();
    }catch{}
  }
});

/* -------------------- UI Injection (adds views & nav items) -------------------- */
function ensureView(viewId, title, html){
  let view = $(`#view-${viewId}`);
  if(!view){
    // create section
    const main = $("main.container") || $("main") || document.body;
    view = document.createElement("section");
    view.className = "view";
    view.id = `view-${viewId}`;
    view.innerHTML = html;
    main.appendChild(view);
  }else{
    // do not overwrite if user already has content; but we can ensure essential placeholders exist
  }
  return view;
}

function ensureNavItem(viewId, label){
  const nav = $(".nav");
  if(!nav) return null;
  const exists = nav.querySelector(`[data-view="${viewId}"]`);
  if(exists) return exists;

  const btn = document.createElement("button");
  btn.className = "nav-item";
  btn.dataset.view = viewId;
  btn.textContent = label;
  nav.appendChild(btn);
  return btn;
}

function wireNav(){
  $$(".nav-item").forEach(btn => {
    btn.onclick = () => {
      $$(".nav-item").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");

      const view = btn.dataset.view;
      $$(".view").forEach(v => v.classList.remove("active"));
      $(`#view-${view}`)?.classList.add("active");

      renderAll();
    };
  });
}

function ensureExtraUI(){
  // Add new nav items
  ensureNavItem("customers", "العملاء");
  ensureNavItem("suppliers", "الموردين");
  ensureNavItem("purchases", "المشتريات");
  ensureNavItem("returns", "المرتجعات");
  ensureNavItem("reports", "التقارير");
  ensureNavItem("pos", "POS");
  ensureNavItem("settings", "الإعدادات");

  // Create views if missing
  ensureView("customers", "العملاء", `
    <div class="card">
      <div class="card-head">
        <h2>العملاء</h2>
        <div class="row">
          <input id="custSearch" class="input" placeholder="بحث بالاسم أو الهاتف..." />
          <button id="btnAddCustomer" class="btn primary">+ عميل</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>الاسم</th><th>الهاتف</th><th>النقاط</th><th>الرصيد</th><th></th>
            </tr>
          </thead>
          <tbody id="customersTbody"></tbody>
        </table>
      </div>
    </div>
  `);

  ensureView("suppliers", "الموردين", `
    <div class="card">
      <div class="card-head">
        <h2>الموردين</h2>
        <div class="row">
          <input id="supSearch" class="input" placeholder="بحث بالاسم أو الهاتف..." />
          <button id="btnAddSupplier" class="btn primary">+ مورد</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>الاسم</th><th>الهاتف</th><th></th>
            </tr>
          </thead>
          <tbody id="suppliersTbody"></tbody>
        </table>
      </div>
    </div>
  `);

  ensureView("purchases", "المشتريات", `
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>إنشاء أمر شراء (PO)</h2>
          <div class="muted">PO → GRN → فاتورة مشتريات</div>
        </div>
        <div class="form">
          <div class="field">
            <label>المورد</label>
            <select id="poSupplier" class="input"></select>
          </div>

          <div class="field">
            <label>إضافة صنف للأمر</label>
            <div class="row">
              <select id="poProduct" class="input"></select>
              <input id="poQty" type="number" min="1" value="1" class="input small" />
              <input id="poCost" type="number" step="0.01" value="0" class="input small" placeholder="تكلفة" />
              <button id="btnAddPoLine" class="btn">إضافة</button>
            </div>
          </div>

          <div class="table-wrap">
            <table class="table">
              <thead><tr><th>الصنف</th><th>كمية</th><th>تكلفة</th><th>إجمالي</th><th></th></tr></thead>
              <tbody id="poCartTbody"></tbody>
            </table>
          </div>

          <div class="summary">
            <div class="sum-row"><span>إجمالي تقديري</span><strong id="poCartTotal">0</strong></div>
            <div class="row">
              <button id="btnCreatePO" class="btn primary grow">إنشاء PO</button>
              <button id="btnClearPO" class="btn danger">تفريغ</button>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2>أوامر الشراء (PO)</h2>
          <div class="row">
            <input id="poSearch" class="input" placeholder="بحث برقم PO..." />
          </div>
        </div>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>رقم</th><th>المورد</th><th>الحالة</th><th>تاريخ</th><th></th></tr></thead>
            <tbody id="poTbody"></tbody>
          </table>
        </div>

        <div class="divider"></div>

        <div class="card-head">
          <h2>المستلمات (GRN)</h2>
          <div class="muted">تزيد المخزون تلقائيًا</div>
        </div>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>رقم</th><th>PO</th><th>المورد</th><th>تاريخ</th><th></th></tr></thead>
            <tbody id="grnTbody"></tbody>
          </table>
        </div>

        <div class="divider"></div>

        <div class="card-head">
          <h2>فواتير المشتريات</h2>
        </div>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>رقم</th><th>المورد</th><th>الإجمالي</th><th>تاريخ</th><th></th></tr></thead>
            <tbody id="buyInvTbody"></tbody>
          </table>
        </div>
      </div>
    </div>
  `);

  ensureView("returns", "المرتجعات", `
    <div class="card">
      <div class="card-head">
        <h2>إنشاء مرتجع</h2>
        <div class="row">
          <input id="retSearch" class="input" placeholder="ابحث برقم فاتورة البيع..." />
          <button id="btnFindSale" class="btn">بحث</button>
        </div>
      </div>
      <div id="retSaleBox" class="muted">ابحث عن فاتورة بيع ثم اختر الأصناف المراد إرجاعها.</div>
      <div class="divider"></div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>المنتج</th><th>سعر</th><th>الكمية في الفاتورة</th><th>كمية مرتجع</th></tr></thead>
          <tbody id="retLinesTbody"></tbody>
        </table>
      </div>
      <div class="summary">
        <div class="row">
          <select id="retMethod" class="input small">
            <option value="CASH">كاش</option>
            <option value="CARD">فيزا</option>
            <option value="BANK">تحويل</option>
          </select>
          <input id="retNote" class="input" placeholder="ملاحظة" />
          <button id="btnCreateReturn" class="btn primary grow">تأكيد المرتجع</button>
        </div>
      </div>

      <div class="divider"></div>
      <div class="card-head"><h2>سجل المرتجعات</h2></div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>رقم</th><th>فاتورة</th><th>المبلغ</th><th>تاريخ</th><th></th></tr></thead>
          <tbody id="returnsTbody"></tbody>
        </table>
      </div>
    </div>
  `);

  ensureView("reports", "التقارير", `
    <div class="card">
      <div class="card-head">
        <h2>التقارير</h2>
        <div class="row">
          <select id="repRange" class="input small">
            <option value="today">اليوم</option>
            <option value="7">آخر 7 أيام</option>
            <option value="30">آخر 30 يوم</option>
            <option value="custom">مخصص</option>
          </select>
          <input id="repFrom" class="input small" type="date" />
          <input id="repTo" class="input small" type="date" />
          <button id="btnRunReport" class="btn primary">تشغيل</button>
        </div>
      </div>

      <div class="grid-4" style="margin-top:12px;">
        <div class="card kpi"><div class="kpi-title">عدد الفواتير</div><div class="kpi-value" id="repInvCount">0</div></div>
        <div class="card kpi"><div class="kpi-title">الإيراد</div><div class="kpi-value" id="repRevenue">0</div></div>
        <div class="card kpi"><div class="kpi-title">الربح (تقريبي)</div><div class="kpi-value" id="repProfit">0</div></div>
        <div class="card kpi warn"><div class="kpi-title">أصناف منخفضة</div><div class="kpi-value" id="repLowStock">0</div></div>
      </div>

      <div class="grid-2" style="margin-top:12px;">
        <div class="card">
          <div class="card-head"><h2>أفضل المنتجات</h2></div>
          <div class="table-wrap">
            <table class="table">
              <thead><tr><th>المنتج</th><th>الكمية</th></tr></thead>
              <tbody id="repTopTbody"></tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-head"><h2>توقع نفاد المخزون (Burn Rate)</h2></div>
          <div class="table-wrap">
            <table class="table">
              <thead><tr><th>المنتج</th><th>المتاح</th><th>معدل بيع/يوم</th><th>أيام متوقعة</th></tr></thead>
              <tbody id="repBurnTbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  `);

  ensureView("pos", "POS", `
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <h2>POS - كاشير</h2>
          <div class="muted">F2 للبحث • F9 للدفع • Enter للباركود</div>
        </div>

        <div class="form">
          <div class="row">
            <input id="posSearch" class="input" placeholder="بحث سريع أو باركود..." />
            <input id="posQty" type="number" min="1" value="1" class="input small" />
            <button id="btnPosAddFirst" class="btn">إضافة</button>
          </div>

          <div class="row">
            <select id="posCustomer" class="input"></select>
            <select id="posPay" class="input small">
              <option value="CASH">كاش</option>
              <option value="CARD">فيزا</option>
              <option value="BANK">تحويل</option>
            </select>
            <input id="posDiscount" type="number" step="0.01" value="0" class="input small" placeholder="خصم" />
          </div>

          <div class="table-wrap" style="margin-top:10px;">
            <table class="table">
              <thead><tr><th>المنتج</th><th>سعر</th><th>كمية</th><th>إجمالي</th><th></th></tr></thead>
              <tbody id="posCartTbody"></tbody>
            </table>
          </div>

          <div class="summary">
            <div class="sum-row"><span>الإجمالي قبل الضريبة</span><strong id="posSubtotal">0</strong></div>
            <div class="sum-row"><span>VAT</span><strong id="posVat">0</strong></div>
            <div class="sum-row"><span>الإجمالي النهائي</span><strong id="posTotal">0</strong></div>

            <div class="row">
              <button id="btnPosCheckout" class="btn primary grow">دفع / إصدار فاتورة</button>
              <button id="btnPosClear" class="btn danger">تفريغ</button>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h2>قائمة المنتجات</h2></div>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>المنتج</th><th>السعر</th><th>المتاح</th><th></th></tr></thead>
            <tbody id="posProductsTbody"></tbody>
          </table>
        </div>
      </div>
    </div>
  `);

  ensureView("settings", "الإعدادات", `
    <div class="card">
      <div class="card-head"><h2>إعدادات النظام</h2></div>
      <div class="form">
        <div class="row">
          <div class="field grow">
            <label>اسم الكافيه</label>
            <input id="setCafeName" class="input" />
          </div>
          <div class="field grow">
            <label>العملة</label>
            <input id="setCurrency" class="input" />
          </div>
        </div>

        <div class="row">
          <div class="field grow">
            <label>الرقم الضريبي</label>
            <input id="setTaxNo" class="input" />
          </div>
          <div class="field grow">
            <label>VAT % (مثال 0.15)</label>
            <input id="setVat" class="input" type="number" step="0.01" />
          </div>
        </div>

        <div class="row">
          <div class="field grow">
            <label>العنوان</label>
            <input id="setAddress" class="input" />
          </div>
          <div class="field grow">
            <label>الهاتف</label>
            <input id="setPhone" class="input" />
          </div>
        </div>

        <div class="row">
          <label class="chip">
            <input id="setEncrypt" type="checkbox" />
            <span>تفعيل تشفير البيانات (AES-GCM)</span>
          </label>
          <button id="btnSaveSettings" class="btn primary">حفظ</button>
        </div>

        <div class="divider"></div>

        <div class="row">
          <button id="btnBackup" class="chip">تصدير نسخة</button>
          <label class="chip file">
            استيراد
            <input id="importFile2" type="file" accept="application/json" hidden />
          </label>
          <button id="btnReset2" class="chip danger">إعادة ضبط</button>
        </div>

        <div class="muted small" style="margin-top:10px;">
          ⚠️ لو فعلت التشفير: لازم تحتفظ بكلمة المرور. بدونها لن يمكنك استرجاع البيانات.
        </div>
      </div>
    </div>
  `);

  wireNav();
}

/* -------------------- Existing Top Buttons fallback -------------------- */
function wireTopButtons(){
  // If old buttons exist in header, keep them working
  $("#btnBackup")?.addEventListener("click", () => exportBackup());
  $("#btnReset")?.addEventListener("click", () => resetAll());

  const importFile = $("#importFile");
  importFile?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if(!f) return;
    await importBackupFile(f);
    e.target.value = "";
  });
}

/* -------------------- Export/Import/Reset -------------------- */
function exportBackup(){
  const blob = new Blob([JSON.stringify(state, null, 2)], {type:"application/json"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `cafe-erp-v2-backup-${ymd()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

async function importBackupFile(file){
  try{
    const text = await file.text();
    const obj = JSON.parse(text);
    if(!obj || !obj.meta || !obj.products) throw new Error("invalid");

    state = obj;
    // ensure meta.version = 2
    state.meta = state.meta || {};
    state.meta.version = 2;
    await saveState(state);
    renderAll();
    alert("تم الاستيراد بنجاح ✅");
  }catch{
    alert("فشل الاستيراد. الملف غير صالح.");
  }
}

async function resetAll(){
  if(!confirm("أكيد؟ سيتم حذف كل البيانات.")) return;
  localStorage.removeItem(STORAGE_KEY_V2);
  state = defaultStateV2();

  // seed demo stock
  const t = state.meta.createdAt;
  for(const p of state.products){
    state.inventoryLedger.unshift({
      id: uid("led"),
      createdAt: t,
      productId: p.id,
      type: "IN",
      qty: 20,
      refType: "SEED",
      refId: "seed",
      note: "رصيد افتتاحي"
    });
  }
  await saveState(state);
  renderAll();
}

/* -------------------- Alerts (low stock) -------------------- */
function updateLowStockBadge(){
  const count = lowStockList().length;
  const el = $("#alertsCount");
  if(el) el.textContent = String(count);

  // update alerts panel if exists
  const panel = $("#alertsPanel");
  if(panel){
    const lows = lowStockList();
    panel.innerHTML = lows.length ? lows.map(p => `
      <div class="alert">
        <div class="alert-title">⚠️ ${escapeHtml(p.name)}</div>
        <div class="alert-sub">المتاح: <strong>${p.stock}</strong> • حد التنبيه: ${p.reorderLevel}</div>
      </div>
    `).join("") : `<div class="muted">لا توجد تنبيهات ✅</div>`;
  }
}

/* -------------------- Products (extends existing UI) -------------------- */
function fillProductSelects(){
  const products = listProductsWithStock();
  const opts = products.map(p => `<option value="${p.id}">${escapeHtml(p.name)} (متاح: ${p.stock})</option>`).join("");

  $("#saleProduct") && ($("#saleProduct").innerHTML = opts);
  $("#invProduct")  && ($("#invProduct").innerHTML  = `<option value="">اختر منتج</option>${opts}`);
  $("#poProduct")   && ($("#poProduct").innerHTML   = `<option value="">اختر صنف</option>${opts}`);
}

function renderProducts(){
  const tbody = $("#productsTbody");
  if(!tbody) return;

  const q = ($("#productSearch")?.value || "").trim().toLowerCase();
  const products = listProductsWithStock()
    .filter(p => !q || p.name.toLowerCase().includes(q) || (p.category||"").toLowerCase().includes(q) || (p.barcode||"").toLowerCase().includes(q));

  tbody.innerHTML = products.map(p => {
    const st = Number(p.stock);
    const rl = Number(p.reorderLevel||0);
    let pill="ok", label="جيد";
    if(st <= rl && st > 0){ pill="warn"; label="قرب ينفذ"; }
    if(st <= 0){ pill="bad"; label="نفذ"; }

    return `
      <tr>
        <td>${escapeHtml(p.name)}</td>
        <td>${formatCurrency(p.price)}</td>
        <td>${formatCurrency(p.cost)}</td>
        <td><strong>${st}</strong> <span class="pill ${pill}">${label}</span></td>
        <td>${rl}</td>
        <td>${escapeHtml(p.category||"-")}</td>
        <td class="row">
          <button class="btn" data-edit-prod="${p.id}">تعديل</button>
          <button class="btn" data-adj-stock="${p.id}">تعديل مخزون</button>
          <button class="btn danger" data-del-prod="${p.id}">حذف</button>
        </td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="7" class="muted">لا توجد منتجات.</td></tr>`;

  $$("[data-edit-prod]").forEach(b => b.onclick = () => openProductForm(b.dataset.editProd));
  $$("[data-del-prod]").forEach(b => b.onclick = () => deleteProduct(b.dataset.delProd));
  $$("[data-adj-stock]").forEach(b => b.onclick = () => openStockAdjust(b.dataset.adjStock));
}

function openProductForm(productId=null){
  const isEdit = !!productId;
  const p = isEdit
    ? state.products.find(x => x.id === productId)
    : { name:"", price:0, cost:0, barcode:"", category:"", reorderLevel:0 };

  if(isEdit && !p){ alert("المنتج غير موجود."); return; }

  openModal(isEdit ? "تعديل منتج" : "إضافة منتج", `
    <div class="form">
      <div class="field"><label>اسم المنتج</label><input id="pfName" class="input" value="${escapeAttr(p.name)}" /></div>
      <div class="row">
        <div class="field grow"><label>سعر البيع</label><input id="pfPrice" class="input" type="number" step="0.01" value="${Number(p.price||0)}" /></div>
        <div class="field grow"><label>التكلفة</label><input id="pfCost" class="input" type="number" step="0.01" value="${Number(p.cost||0)}" /></div>
      </div>
      <div class="row">
        <div class="field grow"><label>باركود</label><input id="pfBarcode" class="input" value="${escapeAttr(p.barcode||"")}" /></div>
        <div class="field grow"><label>تصنيف</label><input id="pfCat" class="input" value="${escapeAttr(p.category||"")}" /></div>
      </div>
      <div class="row">
        <div class="field grow"><label>حد التنبيه</label><input id="pfReorder" class="input" type="number" step="1" value="${Number(p.reorderLevel||0)}" /></div>
      </div>

      <div class="row">
        <button id="pfSave" class="btn primary grow">${isEdit ? "حفظ" : "إضافة"}</button>
        <button id="pfCancel" class="btn danger">إلغاء</button>
      </div>
    </div>
  `);

  $("#pfCancel").onclick = closeModal;
  $("#pfSave").onclick = async () => {
    const name = ($("#pfName").value||"").trim();
    const price = Number($("#pfPrice").value);
    const cost  = Number($("#pfCost").value);
    const barcode = ($("#pfBarcode").value||"").trim();
    const category = ($("#pfCat").value||"").trim();
    const reorderLevel = Number($("#pfReorder").value);

    if(!name) return alert("اكتب اسم المنتج.");
    if(price < 0 || cost < 0 || reorderLevel < 0) return alert("قيم غير صحيحة.");

    if(isEdit){
      Object.assign(p, { name, price, cost, barcode, category, reorderLevel });
      audit("EDIT_PRODUCT", {id: p.id});
    }else{
      state.products.unshift({ id: uid("p"), name, price, cost, barcode, category, reorderLevel });
      audit("ADD_PRODUCT", {name});
      // optional: seed 0 stock (no ledger entry)
    }

    await saveState(state);
    closeModal();
    renderAll();
  };
}

async function deleteProduct(id){
  const p = state.products.find(x => x.id === id);
  if(!p) return;
  if(!confirm(`حذف المنتج: ${p.name} ؟`)) return;

  // prevent delete if referenced in ledger/invoices (simple check)
  const used = state.inventoryLedger.some(m => m.productId === id);
  if(used && !confirm("هذا المنتج له حركات مخزون/مبيعات. حذفُه قد يسبب تقارير خاطئة. هل تريد المتابعة؟")) return;

  state.products = state.products.filter(x => x.id !== id);
  audit("DELETE_PRODUCT", {id});
  await saveState(state);
  renderAll();
}

function openStockAdjust(productId){
  const p = state.products.find(x => x.id === productId);
  if(!p) return;
  const current = getStock(productId);

  openModal(`تعديل مخزون: ${p.name}`, `
    <div class="form">
      <div class="muted">المتاح الحالي: <strong>${current}</strong></div>
      <div class="field" style="margin-top:10px;">
        <label>قيمة التعديل (موجب أو سالب)</label>
        <input id="adjQty" class="input" type="number" step="1" value="1" />
        <div class="muted small">مثال: +10 توريد، -2 تلف/استهلاك</div>
      </div>
      <div class="field">
        <label>ملاحظة</label>
        <input id="adjNote" class="input" placeholder="سبب التعديل" />
      </div>
      <div class="row">
        <button id="adjSave" class="btn primary grow">تسجيل</button>
        <button id="adjCancel" class="btn danger">إلغاء</button>
      </div>
    </div>
  `);

  $("#adjCancel").onclick = closeModal;
  $("#adjSave").onclick = async () => {
    const qty = Number($("#adjQty").value);
    const note = ($("#adjNote").value||"").trim();
    if(!qty || qty === 0) return alert("اكتب كمية صحيحة.");

    state.inventoryLedger.unshift({
      id: uid("led"),
      createdAt: nowISO(),
      productId,
      type: "ADJ",
      qty,
      refType: "ADJUST",
      refId: uid("adj"),
      note: note || "تعديل مخزون"
    });

    audit("ADJUST_STOCK", {productId, qty});
    await saveState(state);
    closeModal();
    renderAll();
  };
}

/* -------------------- Existing Inventory Movements View (compatible) -------------------- */
function renderMovements(){
  const tbody = $("#movementsTbody");
  if(!tbody) return;

  const rows = state.inventoryLedger.slice(0, 250).map(m => {
    const p = state.products.find(x=>x.id===m.productId);
    const typeLabel = m.type === "IN" ? "توريد +" : (m.type === "OUT" ? "استهلاك -" : "تعديل");
    return `
      <tr>
        <td>${formatDateTime(m.createdAt)}</td>
        <td>${escapeHtml(p?.name || m.productId)}</td>
        <td>${typeLabel}</td>
        <td><strong>${m.qty}</strong></td>
        <td>${escapeHtml(m.note || m.refType || "-")}</td>
      </tr>
    `;
  }).join("");

  tbody.innerHTML = rows || `<tr><td colspan="5" class="muted">لا توجد حركات.</td></tr>`;

  // bind add movement if elements exist
  $("#btnAddMovement") && ($("#btnAddMovement").onclick = addMovementFromUI);
}

async function addMovementFromUI(){
  const pid = $("#invProduct")?.value;
  const qty = Number($("#invQty")?.value);
  const type = $("#invType")?.value;
  const note = ($("#invNote")?.value || "").trim();

  if(!pid) return alert("اختر منتج.");
  if(!qty || qty <= 0) return alert("كمية غير صحيحة.");

  if(type === "OUT" && qty > getStock(pid)){
    return alert("لا يمكن خصم كمية أكبر من المخزون.");
  }

  state.inventoryLedger.unshift({
    id: uid("led"),
    createdAt: nowISO(),
    productId: pid,
    type: type === "IN" ? "IN" : "OUT",
    qty,
    refType: "MANUAL",
    refId: uid("man"),
    note: note || (type === "IN" ? "توريد" : "استهلاك")
  });

  audit("MANUAL_MOVEMENT", {pid, type, qty});
  await saveState(state);

  $("#invQty") && ($("#invQty").value = "1");
  $("#invNote") && ($("#invNote").value = "");
  renderAll();
}

/* -------------------- Customers -------------------- */
function fillCustomerSelects(){
  const opts = state.customers.map(c => `<option value="${c.id}">${escapeHtml(c.name)}${c.phone?` (${escapeHtml(c.phone)})`:""}</option>`).join("");
  $("#posCustomer") && ($("#posCustomer").innerHTML = opts);
}

function renderCustomers(){
  const tbody = $("#customersTbody");
  if(!tbody) return;

  const q = ($("#custSearch")?.value || "").trim().toLowerCase();
  const list = state.customers.filter(c => !q || c.name.toLowerCase().includes(q) || (c.phone||"").toLowerCase().includes(q));

  tbody.innerHTML = list.map(c => `
    <tr>
      <td>${escapeHtml(c.name)}</td>
      <td>${escapeHtml(c.phone||"-")}</td>
      <td><strong>${Number(c.points||0)}</strong></td>
      <td>${formatCurrency(Number(c.balance||0))}</td>
      <td class="row">
        <button class="btn" data-edit-cust="${c.id}">تعديل</button>
        <button class="btn danger" data-del-cust="${c.id}">حذف</button>
      </td>
    </tr>
  `).join("") || `<tr><td colspan="5" class="muted">لا يوجد عملاء.</td></tr>`;

  $("#btnAddCustomer") && ($("#btnAddCustomer").onclick = () => openCustomerForm());
  $("#custSearch") && ($("#custSearch").oninput = () => renderCustomers());

  $$("[data-edit-cust]").forEach(b => b.onclick = () => openCustomerForm(b.dataset.editCust));
  $$("[data-del-cust]").forEach(b => b.onclick = () => deleteCustomer(b.dataset.delCust));
}

function openCustomerForm(id=null){
  const isEdit = !!id;
  const c = isEdit ? state.customers.find(x=>x.id===id) : {name:"", phone:"", points:0, balance:0};
  if(isEdit && !c) return alert("العميل غير موجود.");

  openModal(isEdit ? "تعديل عميل" : "إضافة عميل", `
    <div class="form">
      <div class="field"><label>الاسم</label><input id="cfName" class="input" value="${escapeAttr(c.name)}"/></div>
      <div class="field"><label>الهاتف</label><input id="cfPhone" class="input" value="${escapeAttr(c.phone||"")}"/></div>
      <div class="row">
        <div class="field grow"><label>النقاط</label><input id="cfPoints" class="input" type="number" step="1" value="${Number(c.points||0)}"/></div>
        <div class="field grow"><label>الرصيد</label><input id="cfBalance" class="input" type="number" step="0.01" value="${Number(c.balance||0)}"/></div>
      </div>
      <div class="row">
        <button id="cfSave" class="btn primary grow">حفظ</button>
        <button id="cfCancel" class="btn danger">إلغاء</button>
      </div>
    </div>
  `);

  $("#cfCancel").onclick = closeModal;
  $("#cfSave").onclick = async () => {
    const name = ($("#cfName").value||"").trim();
    const phone = ($("#cfPhone").value||"").trim();
    const points = Number($("#cfPoints").value||0);
    const balance = Number($("#cfBalance").value||0);
    if(!name) return alert("اكتب اسم العميل.");

    if(isEdit){
      Object.assign(c, {name, phone, points, balance});
      audit("EDIT_CUSTOMER", {id:c.id});
    }else{
      state.customers.unshift({ id: uid("c"), name, phone, points, balance });
      audit("ADD_CUSTOMER", {name});
    }
    await saveState(state);
    closeModal();
    renderAll();
  };
}

async function deleteCustomer(id){
  const c = state.customers.find(x=>x.id===id);
  if(!c) return;
  if(c.name === "عميل كاش") return alert("لا يمكن حذف عميل كاش.");
  if(!confirm(`حذف العميل: ${c.name}?`)) return;

  const used = state.salesInvoices.some(inv => inv.customerId === id);
  if(used && !confirm("هذا العميل مرتبط بفواتير. حذفُه قد يؤثر على التقارير. متابعة؟")) return;

  state.customers = state.customers.filter(x=>x.id!==id);
  audit("DELETE_CUSTOMER", {id});
  await saveState(state);
  renderAll();
}

/* -------------------- Suppliers -------------------- */
function fillSupplierSelect(){
  const sup = state.suppliers;
  const sel = $("#poSupplier");
  if(!sel) return;

  sel.innerHTML = `<option value="">اختر مورد</option>` + sup.map(s => `<option value="${s.id}">${escapeHtml(s.name)}</option>`).join("");
}

function renderSuppliers(){
  const tbody = $("#suppliersTbody");
  if(!tbody) return;

  const q = ($("#supSearch")?.value || "").trim().toLowerCase();
  const list = state.suppliers.filter(s => !q || s.name.toLowerCase().includes(q) || (s.phone||"").toLowerCase().includes(q));

  tbody.innerHTML = list.map(s => `
    <tr>
      <td>${escapeHtml(s.name)}</td>
      <td>${escapeHtml(s.phone||"-")}</td>
      <td class="row">
        <button class="btn" data-edit-sup="${s.id}">تعديل</button>
        <button class="btn danger" data-del-sup="${s.id}">حذف</button>
      </td>
    </tr>
  `).join("") || `<tr><td colspan="3" class="muted">لا يوجد موردين.</td></tr>`;

  $("#btnAddSupplier") && ($("#btnAddSupplier").onclick = () => openSupplierForm());
  $("#supSearch") && ($("#supSearch").oninput = () => renderSuppliers());
  $$("[data-edit-sup]").forEach(b => b.onclick = () => openSupplierForm(b.dataset.editSup));
  $$("[data-del-sup]").forEach(b => b.onclick = () => deleteSupplier(b.dataset.delSup));
}

function openSupplierForm(id=null){
  const isEdit = !!id;
  const s = isEdit ? state.suppliers.find(x=>x.id===id) : {name:"", phone:""};
  if(isEdit && !s) return alert("المورد غير موجود.");

  openModal(isEdit ? "تعديل مورد" : "إضافة مورد", `
    <div class="form">
      <div class="field"><label>اسم المورد</label><input id="sfName" class="input" value="${escapeAttr(s.name)}"/></div>
      <div class="field"><label>الهاتف</label><input id="sfPhone" class="input" value="${escapeAttr(s.phone||"")}"/></div>
      <div class="row">
        <button id="sfSave" class="btn primary grow">حفظ</button>
        <button id="sfCancel" class="btn danger">إلغاء</button>
      </div>
    </div>
  `);

  $("#sfCancel").onclick = closeModal;
  $("#sfSave").onclick = async () => {
    const name = ($("#sfName").value||"").trim();
    const phone = ($("#sfPhone").value||"").trim();
    if(!name) return alert("اكتب اسم المورد.");

    if(isEdit){
      Object.assign(s, {name, phone});
      audit("EDIT_SUPPLIER", {id:s.id});
    }else{
      state.suppliers.unshift({ id: uid("s"), name, phone });
      audit("ADD_SUPPLIER", {name});
    }
    await saveState(state);
    closeModal();
    renderAll();
  };
}

async function deleteSupplier(id){
  const s = state.suppliers.find(x=>x.id===id);
  if(!s) return;
  if(!confirm(`حذف المورد: ${s.name}?`)) return;

  const used = state.purchaseOrders.some(po=>po.supplierId===id) || state.purchaseInvoices.some(b=>b.supplierId===id);
  if(used && !confirm("هذا المورد مرتبط بمشتريات. حذفُه قد يؤثر على السجلات. متابعة؟")) return;

  state.suppliers = state.suppliers.filter(x=>x.id!==id);
  audit("DELETE_SUPPLIER", {id});
  await saveState(state);
  renderAll();
}

/* -------------------- Sales Invoices (core) -------------------- */
function computeSaleTotals(lines, discount, vatRate){
  const subtotal = lines.reduce((a,c)=>a + (c.price*c.qty), 0);
  const disc = Number(discount||0);
  const vat = Number(vatRate||0);
  const vatAmount = (subtotal - disc) * vat;
  const total = (subtotal - disc) + vatAmount;
  return { subtotal, disc, vat, vatAmount, total };
}

function grantLoyalty(customerId, total){
  const c = state.customers.find(x=>x.id===customerId);
  if(!c) return;
  if(!state.settings?.loyalty?.enabled) return;

  const per10 = Number(state.settings.loyalty.pointsPer10 || 0);
  if(per10 <= 0) return;

  const pts = Math.floor(Number(total||0) / 10) * per10;
  c.points = Number(c.points||0) + pts;
}

async function createSaleInvoice({customerId, paymentMethod, discount=0, vatRate, lines}){
  // Validate
  if(!lines || !lines.length) throw new Error("empty cart");
  for(const l of lines){
    const stock = getStock(l.productId);
    if(l.qty <= 0) throw new Error("bad qty");
    if(l.qty > stock) throw new Error(`المخزون غير كافٍ للمنتج: ${l.name}`);
  }

  const saleNo = ++state.counters.sale;
  const createdAt = nowISO();
  const vat = (vatRate ?? state.settings.vatRate);

  const totals = computeSaleTotals(lines, discount, vat);
  const customer = state.customers.find(c=>c.id===customerId) || state.customers[0];

  const inv = {
    id: uid("sale"),
    saleNo,
    customerId: customer.id,
    customerName: customer.name,
    createdAt,
    status: "مدفوع",
    discount: totals.disc,
    vatRate: totals.vat,
    paymentMethod: paymentMethod || "CASH",
    lines: lines.map(l => ({
      productId: l.productId,
      name: l.name,
      price: Number(l.price),
      qty: Number(l.qty),
      total: Number(l.price)*Number(l.qty)
    })),
    subtotal: totals.subtotal,
    vatAmount: totals.vatAmount,
    total: totals.total
  };

  // Ledger OUT for each line
  for(const l of inv.lines){
    state.inventoryLedger.unshift({
      id: uid("led"),
      createdAt,
      productId: l.productId,
      type: "OUT",
      qty: l.qty,
      refType: "SALE",
      refId: inv.id,
      note: `بيع - فاتورة #${saleNo}`
    });
  }

  // Loyalty points
  grantLoyalty(inv.customerId, inv.total);

  state.salesInvoices.unshift(inv);
  audit("CREATE_SALE", {saleNo, total: inv.total});
  await saveState(state);
  return inv;
}

/* -------------------- Dashboard (compatible with your old view) -------------------- */
function renderDashboard(){
  if(!$("#view-dashboard")) return;

  $("#todayDate") && ($("#todayDate").textContent = `اليوم: ${ymd()}`);

  const today = ymd();
  const todayInvoices = state.salesInvoices.filter(inv => sameDay(inv.createdAt, today));
  const revenue = todayInvoices.reduce((a,c)=>a+Number(c.total||0),0);

  $("#kpiSalesToday") && ($("#kpiSalesToday").textContent = formatCurrency(revenue));
  $("#kpiOrdersToday") && ($("#kpiOrdersToday").textContent = String(todayInvoices.length));
  $("#kpiProducts") && ($("#kpiProducts").textContent = String(state.products.length));
  $("#kpiLowStock") && ($("#kpiLowStock").textContent = String(lowStockList().length));

  const tbody = $("#todayInvoicesTbody");
  if(tbody){
    tbody.innerHTML = todayInvoices.slice(0, 30).map(inv => `
      <tr>
        <td><strong>#${inv.saleNo}</strong></td>
        <td>${escapeHtml(inv.customerName)}</td>
        <td>${formatCurrency(inv.total)}</td>
        <td><span class="pill ok">${escapeHtml(inv.status||"مدفوع")}</span></td>
        <td>${formatTime(inv.createdAt)}</td>
        <td class="row">
          <button class="btn" data-open-sale="${inv.id}">عرض</button>
          <button class="btn" data-print-sale="${inv.id}">طباعة</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="6" class="muted">لا توجد طلبات اليوم.</td></tr>`;

    $$("[data-open-sale]").forEach(b => b.onclick = () => openSaleInvoice(b.dataset.openSale));
    $$("[data-print-sale]").forEach(b => b.onclick = () => printSaleInvoice(b.dataset.printSale));
  }
}

/* -------------------- Print Sale Invoice (uses existing printArea) -------------------- */
function openSaleInvoice(id){
  const inv = state.salesInvoices.find(x=>x.id===id);
  if(!inv) return alert("الفاتورة غير موجودة.");

  openModal(`فاتورة #${inv.saleNo}`, `
    <div class="muted">
      التاريخ: ${formatDateTime(inv.createdAt)} • العميل: <strong>${escapeHtml(inv.customerName)}</strong>
      • الدفع: <strong>${escapeHtml(inv.paymentMethod)}</strong>
    </div>
    <div class="divider"></div>

    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>المنتج</th><th>سعر</th><th>كمية</th><th>إجمالي</th></tr></thead>
        <tbody>
          ${inv.lines.map(l=>`
            <tr>
              <td>${escapeHtml(l.name)}</td>
              <td>${formatCurrency(l.price)}</td>
              <td>${l.qty}</td>
              <td><strong>${formatCurrency(l.total)}</strong></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>

    <div class="divider"></div>
    <div class="sum-row"><span>Subtotal</span><strong>${formatCurrency(inv.subtotal)}</strong></div>
    <div class="sum-row"><span>Discount</span><strong>${formatCurrency(inv.discount)}</strong></div>
    <div class="sum-row"><span>VAT</span><strong>${formatCurrency(inv.vatAmount)}</strong></div>
    <div class="sum-row"><span>Total</span><strong>${formatCurrency(inv.total)}</strong></div>

    <div class="row">
      <button id="modalPrintSale" class="btn primary grow">طباعة</button>
      <button class="btn" id="modalCloseX">إغلاق</button>
    </div>
  `);

  $("#modalCloseX").onclick = closeModal;
  $("#modalPrintSale").onclick = () => printSaleInvoice(inv.id);
}

function printSaleInvoice(id){
  const inv = state.salesInvoices.find(x=>x.id===id);
  if(!inv) return alert("الفاتورة غير موجودة.");

  const printArea = $("#printArea");
  if(!printArea) return alert("printArea غير موجود.");

  const s = state.settings;

  printArea.innerHTML = `
    <div class="print-sheet">
      <div class="print-head">
        <div>
          <div style="font-weight:900; font-size:18px;">${escapeHtml(s.cafeName)}</div>
          <div style="color:#555; font-size:12px;">${escapeHtml(s.address)} • ${escapeHtml(s.phone)}</div>
          <div style="color:#555; font-size:12px;">الرقم الضريبي: ${escapeHtml(s.taxNo)}</div>
        </div>
        <div style="text-align:left;">
          <div><strong>#${inv.saleNo}</strong></div>
          <div style="color:#555; font-size:12px;">${formatDateTime(inv.createdAt)}</div>
          <div style="color:#555; font-size:12px;">${escapeHtml(inv.paymentMethod)}</div>
        </div>
      </div>

      <div style="margin-bottom:10px;">
        <strong>العميل:</strong> ${escapeHtml(inv.customerName)}
      </div>

      <table class="print-table">
        <thead><tr><th>المنتج</th><th>سعر</th><th>كمية</th><th>إجمالي</th></tr></thead>
        <tbody>
          ${inv.lines.map(l=>`
            <tr>
              <td>${escapeHtml(l.name)}</td>
              <td>${formatCurrency(l.price)}</td>
              <td>${l.qty}</td>
              <td>${formatCurrency(l.total)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>

      <div style="margin-top:12px;">
        <div style="display:flex; justify-content:space-between;"><span>Subtotal</span><strong>${formatCurrency(inv.subtotal)}</strong></div>
        <div style="display:flex; justify-content:space-between;"><span>Discount</span><strong>${formatCurrency(inv.discount)}</strong></div>
        <div style="display:flex; justify-content:space-between;"><span>VAT</span><strong>${formatCurrency(inv.vatAmount)}</strong></div>
        <div style="display:flex; justify-content:space-between; font-size:16px;"><span><strong>Total</strong></span><span><strong>${formatCurrency(inv.total)}</strong></span></div>
      </div>

      <div style="margin-top:16px; color:#666; font-size:12px;">شكرًا لزيارتكم ☕</div>
    </div>
  `;

  window.print();
}

/* -------------------- Purchases: PO -> GRN -> Purchase Invoice -------------------- */
let poCart = [];

function renderPOCart(){
  const tbody = $("#poCartTbody");
  if(!tbody) return;

  const rows = poCart.map((l, idx) => {
    const p = state.products.find(x=>x.id===l.productId);
    const total = Number(l.qty)*Number(l.cost);
    return `
      <tr>
        <td>${escapeHtml(p?.name||l.productId)}</td>
        <td>${l.qty}</td>
        <td>${formatCurrency(l.cost)}</td>
        <td><strong>${formatCurrency(total)}</strong></td>
        <td><button class="btn danger" data-po-del="${idx}">حذف</button></td>
      </tr>
    `;
  }).join("");

  tbody.innerHTML = rows || `<tr><td colspan="5" class="muted">لا يوجد أصناف في PO.</td></tr>`;

  const total = poCart.reduce((a,c)=>a + Number(c.qty)*Number(c.cost), 0);
  $("#poCartTotal") && ($("#poCartTotal").textContent = formatCurrency(total));

  $$("[data-po-del]").forEach(b => b.onclick = () => {
    const idx = Number(b.dataset.poDel);
    poCart.splice(idx,1);
    renderPOCart();
  });
}

function wirePurchasesUI(){
  $("#btnAddPoLine") && ($("#btnAddPoLine").onclick = () => {
    const supplierId = $("#poSupplier")?.value;
    const productId  = $("#poProduct")?.value;
    const qty = Number($("#poQty")?.value);
    const cost = Number($("#poCost")?.value);

    if(!supplierId) return alert("اختر مورد أولاً.");
    if(!productId) return alert("اختر صنف.");
    if(!qty || qty <= 0) return alert("كمية غير صحيحة.");
    if(cost < 0) return alert("تكلفة غير صحيحة.");

    poCart.push({productId, qty, cost});
    renderPOCart();
  });

  $("#btnClearPO") && ($("#btnClearPO").onclick = () => { poCart = []; renderPOCart(); });

  $("#btnCreatePO") && ($("#btnCreatePO").onclick = async () => {
    const supplierId = $("#poSupplier")?.value;
    if(!supplierId) return alert("اختر مورد.");
    if(poCart.length === 0) return alert("أضف أصناف للأمر.");

    const poNo = ++state.counters.po;
    const po = {
      id: uid("po"),
      poNo,
      supplierId,
      status: "OPEN",
      createdAt: nowISO(),
      lines: poCart.map(l => ({productId:l.productId, qty:Number(l.qty), cost:Number(l.cost)}))
    };
    state.purchaseOrders.unshift(po);
    audit("CREATE_PO", {poNo});

    poCart = [];
    await saveState(state);
    renderAll();
    alert(`تم إنشاء PO رقم #${poNo} ✅`);
  });

  $("#poSearch") && ($("#poSearch").oninput = () => renderPOList());
}

function renderPOList(){
  const tbody = $("#poTbody");
  if(!tbody) return;
  const q = ($("#poSearch")?.value || "").trim();

  tbody.innerHTML = state.purchaseOrders
    .filter(po => !q || String(po.poNo).includes(q))
    .map(po => {
      const sup = state.suppliers.find(s=>s.id===po.supplierId);
      return `
        <tr>
          <td><strong>#${po.poNo}</strong></td>
          <td>${escapeHtml(sup?.name||"-")}</td>
          <td><span class="pill ${po.status==="RECEIVED"?"ok":"warn"}">${escapeHtml(po.status)}</span></td>
          <td>${formatDateTime(po.createdAt)}</td>
          <td class="row">
            <button class="btn" data-po-open="${po.id}">عرض</button>
            <button class="btn primary" data-po-recv="${po.id}">استلام GRN</button>
          </td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="5" class="muted">لا توجد أوامر شراء.</td></tr>`;

  $$("[data-po-open]").forEach(b => b.onclick = () => openPODetails(b.dataset.poOpen));
  $$("[data-po-recv]").forEach(b => b.onclick = () => openReceiveGRN(b.dataset.poRecv));
}

function openPODetails(poId){
  const po = state.purchaseOrders.find(x=>x.id===poId);
  if(!po) return;

  const sup = state.suppliers.find(s=>s.id===po.supplierId);

  openModal(`PO #${po.poNo}`, `
    <div class="muted">المورد: <strong>${escapeHtml(sup?.name||"-")}</strong> • الحالة: ${escapeHtml(po.status)}</div>
    <div class="divider"></div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>الصنف</th><th>كمية</th><th>تكلفة</th><th>إجمالي</th></tr></thead>
        <tbody>
          ${po.lines.map(l=>{
            const p = state.products.find(x=>x.id===l.productId);
            const t = Number(l.qty)*Number(l.cost);
            return `<tr><td>${escapeHtml(p?.name||"-")}</td><td>${l.qty}</td><td>${formatCurrency(l.cost)}</td><td><strong>${formatCurrency(t)}</strong></td></tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
    <div class="divider"></div>
    <div class="row">
      <button class="btn primary grow" id="poDoRecv">استلام GRN</button>
      <button class="btn" id="poClose">إغلاق</button>
    </div>
  `);

  $("#poClose").onclick = closeModal;
  $("#poDoRecv").onclick = () => { closeModal(); openReceiveGRN(poId); };
}

function openReceiveGRN(poId){
  const po = state.purchaseOrders.find(x=>x.id===poId);
  if(!po) return;

  const sup = state.suppliers.find(s=>s.id===po.supplierId);

  openModal(`استلام GRN لـ PO #${po.poNo}`, `
    <div class="muted">المورد: <strong>${escapeHtml(sup?.name||"-")}</strong></div>
    <div class="divider"></div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>الصنف</th><th>كمية PO</th><th>كمية مستلمة</th><th>تكلفة</th></tr></thead>
        <tbody>
          ${po.lines.map(l=>{
            const p = state.products.find(x=>x.id===l.productId);
            return `
              <tr>
                <td>${escapeHtml(p?.name||"-")}</td>
                <td>${l.qty}</td>
                <td><input class="input small" type="number" min="0" value="${l.qty}" data-grn-qty="${l.productId}"/></td>
                <td><input class="input small" type="number" step="0.01" value="${l.cost}" data-grn-cost="${l.productId}"/></td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
    <div class="divider"></div>
    <div class="row">
      <button id="btnConfirmGRN" class="btn primary grow">تأكيد الاستلام</button>
      <button id="btnCancelGRN" class="btn danger">إلغاء</button>
    </div>
  `);

  $("#btnCancelGRN").onclick = closeModal;
  $("#btnConfirmGRN").onclick = async () => {
    const grnNo = ++state.counters.grn;
    const createdAt = nowISO();

    const lines = po.lines.map(l => {
      const qty = Number($(`[data-grn-qty="${l.productId}"]`)?.value || 0);
      const cost = Number($(`[data-grn-cost="${l.productId}"]`)?.value || 0);
      return { productId: l.productId, qty, cost };
    }).filter(x => x.qty > 0);

    if(lines.length === 0) return alert("لا توجد كميات مستلمة.");

    const grn = {
      id: uid("grn"),
      grnNo,
      poId: po.id,
      poNo: po.poNo,
      supplierId: po.supplierId,
      createdAt,
      lines
    };

    // ledger IN + update product cost (latest)
    for(const l of lines){
      state.inventoryLedger.unshift({
        id: uid("led"),
        createdAt,
        productId: l.productId,
        type: "IN",
        qty: l.qty,
        refType: "GRN",
        refId: grn.id,
        note: `استلام GRN #${grnNo} (PO #${po.poNo})`
      });
      const p = state.products.find(p=>p.id===l.productId);
      if(p && l.cost >= 0) p.cost = Number(l.cost);
    }

    po.status = "RECEIVED";
    state.goodsReceipts.unshift(grn);
    audit("RECEIVE_GRN", {grnNo, poNo: po.poNo});

    await saveState(state);
    closeModal();
    renderAll();

    // optionally create purchase invoice
    if(confirm("تم الاستلام ✅ هل تريد إنشاء فاتورة مشتريات الآن؟")){
      openCreatePurchaseInvoice(grn.id);
    }
  };
}

function renderGRNList(){
  const tbody = $("#grnTbody");
  if(!tbody) return;

  tbody.innerHTML = state.goodsReceipts.map(g => {
    const sup = state.suppliers.find(s=>s.id===g.supplierId);
    return `
      <tr>
        <td><strong>#${g.grnNo}</strong></td>
        <td>#${g.poNo}</td>
        <td>${escapeHtml(sup?.name||"-")}</td>
        <td>${formatDateTime(g.createdAt)}</td>
        <td class="row">
          <button class="btn" data-grn-open="${g.id}">عرض</button>
          <button class="btn primary" data-grn-buy="${g.id}">فاتورة مشتريات</button>
        </td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="5" class="muted">لا توجد مستلمات.</td></tr>`;

  $$("[data-grn-open]").forEach(b => b.onclick = () => openGRNDetails(b.dataset.grnOpen));
  $$("[data-grn-buy]").forEach(b => b.onclick = () => openCreatePurchaseInvoice(b.dataset.grnBuy));
}

function openGRNDetails(id){
  const g = state.goodsReceipts.find(x=>x.id===id);
  if(!g) return;
  const sup = state.suppliers.find(s=>s.id===g.supplierId);

  openModal(`GRN #${g.grnNo}`, `
    <div class="muted">PO: #${g.poNo} • المورد: <strong>${escapeHtml(sup?.name||"-")}</strong> • ${formatDateTime(g.createdAt)}</div>
    <div class="divider"></div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>الصنف</th><th>كمية</th><th>تكلفة</th><th>إجمالي</th></tr></thead>
        <tbody>
          ${g.lines.map(l=>{
            const p = state.products.find(x=>x.id===l.productId);
            const t = Number(l.qty)*Number(l.cost);
            return `<tr><td>${escapeHtml(p?.name||"-")}</td><td>${l.qty}</td><td>${formatCurrency(l.cost)}</td><td><strong>${formatCurrency(t)}</strong></td></tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
    <div class="row" style="margin-top:12px;">
      <button class="btn primary grow" id="mkBuy">إنشاء فاتورة مشتريات</button>
      <button class="btn" id="gClose">إغلاق</button>
    </div>
  `);

  $("#gClose").onclick = closeModal;
  $("#mkBuy").onclick = () => { closeModal(); openCreatePurchaseInvoice(id); };
}

function openCreatePurchaseInvoice(grnId){
  const g = state.goodsReceipts.find(x=>x.id===grnId);
  if(!g) return;
  const sup = state.suppliers.find(s=>s.id===g.supplierId);

  const subtotal = g.lines.reduce((a,c)=>a + Number(c.qty)*Number(c.cost), 0);

  openModal("فاتورة مشتريات", `
    <div class="muted">GRN #${g.grnNo} • المورد: <strong>${escapeHtml(sup?.name||"-")}</strong></div>
    <div class="divider"></div>
    <div class="row">
      <input id="buyDiscount" class="input small" type="number" step="0.01" value="0" placeholder="خصم" />
      <input id="buyVat" class="input small" type="number" step="0.01" value="${state.settings.vatRate}" />
      <select id="buyPay" class="input small">
        <option value="BANK">تحويل</option>
        <option value="CASH">كاش</option>
        <option value="CARD">فيزا</option>
      </select>
    </div>

    <div class="divider"></div>
    <div class="muted">Subtotal: <strong>${formatCurrency(subtotal)}</strong></div>

    <div class="row" style="margin-top:12px;">
      <button id="btnCreateBuyInv" class="btn primary grow">إنشاء</button>
      <button id="btnCancelBuyInv" class="btn danger">إلغاء</button>
    </div>
  `);

  $("#btnCancelBuyInv").onclick = closeModal;
  $("#btnCreateBuyInv").onclick = async () => {
    const discount = Number($("#buyDiscount").value||0);
    const vatRate  = Number($("#buyVat").value||0);
    const pay      = $("#buyPay").value;

    const buyNo = ++state.counters.buy;
    const createdAt = nowISO();

    const lines = g.lines.map(l => ({
      productId: l.productId,
      qty: Number(l.qty),
      cost: Number(l.cost),
      total: Number(l.qty)*Number(l.cost)
    }));

    const sub = lines.reduce((a,c)=>a+c.total,0);
    const vatAmount = (sub - discount) * vatRate;
    const total = (sub - discount) + vatAmount;

    const inv = {
      id: uid("buy"),
      buyNo,
      supplierId: g.supplierId,
      grnId: g.id,
      grnNo: g.grnNo,
      createdAt,
      lines,
      subtotal: sub,
      discount,
      vatRate,
      vatAmount,
      total,
      paymentMethod: pay,
      status: "PAID"
    };

    state.purchaseInvoices.unshift(inv);
    audit("CREATE_PURCHASE_INVOICE", {buyNo});

    await saveState(state);
    closeModal();
    renderAll();
    alert(`تم إنشاء فاتورة مشتريات #${buyNo} ✅`);
  };
}

function renderPurchaseInvoices(){
  const tbody = $("#buyInvTbody");
  if(!tbody) return;

  tbody.innerHTML = state.purchaseInvoices.map(inv => {
    const sup = state.suppliers.find(s=>s.id===inv.supplierId);
    return `
      <tr>
        <td><strong>#${inv.buyNo}</strong></td>
        <td>${escapeHtml(sup?.name||"-")}</td>
        <td>${formatCurrency(inv.total)}</td>
        <td>${formatDateTime(inv.createdAt)}</td>
        <td class="row">
          <button class="btn" data-buy-open="${inv.id}">عرض</button>
        </td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="5" class="muted">لا توجد فواتير مشتريات.</td></tr>`;

  $$("[data-buy-open]").forEach(b => b.onclick = () => openBuyInvDetails(b.dataset.buyOpen));
}

function openBuyInvDetails(id){
  const inv = state.purchaseInvoices.find(x=>x.id===id);
  if(!inv) return;
  const sup = state.suppliers.find(s=>s.id===inv.supplierId);

  openModal(`فاتورة مشتريات #${inv.buyNo}`, `
    <div class="muted">المورد: <strong>${escapeHtml(sup?.name||"-")}</strong> • ${formatDateTime(inv.createdAt)}</div>
    <div class="divider"></div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>الصنف</th><th>كمية</th><th>تكلفة</th><th>إجمالي</th></tr></thead>
        <tbody>
          ${inv.lines.map(l=>{
            const p = state.products.find(x=>x.id===l.productId);
            return `<tr><td>${escapeHtml(p?.name||"-")}</td><td>${l.qty}</td><td>${formatCurrency(l.cost)}</td><td><strong>${formatCurrency(l.total)}</strong></td></tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
    <div class="divider"></div>
    <div class="sum-row"><span>Subtotal</span><strong>${formatCurrency(inv.subtotal)}</strong></div>
    <div class="sum-row"><span>Discount</span><strong>${formatCurrency(inv.discount)}</strong></div>
    <div class="sum-row"><span>VAT</span><strong>${formatCurrency(inv.vatAmount)}</strong></div>
    <div class="sum-row"><span>Total</span><strong>${formatCurrency(inv.total)}</strong></div>
    <div class="row">
      <button class="btn" id="buyClose">إغلاق</button>
    </div>
  `);

  $("#buyClose").onclick = closeModal;
}

/* -------------------- Returns -------------------- */
let __returnSaleId = "";

function wireReturnsUI(){
  $("#btnFindSale") && ($("#btnFindSale").onclick = findSaleForReturn);
  $("#btnCreateReturn") && ($("#btnCreateReturn").onclick = createReturnFromUI);
}

function findSaleForReturn(){
  const q = ($("#retSearch")?.value || "").trim();
  if(!q) return alert("اكتب رقم الفاتورة.");

  const inv = state.salesInvoices.find(x => String(x.saleNo) === q);
  if(!inv) return alert("لم يتم العثور على الفاتورة.");

  __returnSaleId = inv.id;

  $("#retSaleBox") && ($("#retSaleBox").innerHTML =
    `<div class="muted">فاتورة: <strong>#${inv.saleNo}</strong> • العميل: <strong>${escapeHtml(inv.customerName)}</strong> • الإجمالي: <strong>${formatCurrency(inv.total)}</strong></div>`
  );

  const tbody = $("#retLinesTbody");
  if(!tbody) return;

  tbody.innerHTML = inv.lines.map(l => `
    <tr>
      <td>${escapeHtml(l.name)}</td>
      <td>${formatCurrency(l.price)}</td>
      <td>${l.qty}</td>
      <td><input class="input small" type="number" min="0" max="${l.qty}" value="0" data-ret-qty="${l.productId}" /></td>
    </tr>
  `).join("");
}

async function createReturnFromUI(){
  if(!__returnSaleId) return alert("اختر فاتورة أولاً.");

  const sale = state.salesInvoices.find(x=>x.id===__returnSaleId);
  if(!sale) return alert("الفاتورة غير موجودة.");

  const items = sale.lines.map(l => {
    const qty = Number($(`[data-ret-qty="${l.productId}"]`)?.value || 0);
    return { productId: l.productId, qty, price: l.price, name:l.name };
  }).filter(x => x.qty > 0);

  if(items.length === 0) return alert("اختر كميات مرتجع.");

  // validate
  for(const it of items){
    const original = sale.lines.find(l=>l.productId===it.productId);
    if(!original || it.qty > original.qty) return alert("كمية مرتجع غير صحيحة.");
  }

  const retNo = ++state.counters.ret;
  const createdAt = nowISO();
  const refundMethod = $("#retMethod")?.value || "CASH";
  const note = ($("#retNote")?.value || "").trim();

  let amount = 0;

  // ledger IN for returns
  for(const it of items){
    amount += Number(it.price) * Number(it.qty);
    state.inventoryLedger.unshift({
      id: uid("led"),
      createdAt,
      productId: it.productId,
      type: "IN",
      qty: it.qty,
      refType: "RETURN",
      refId: String(retNo),
      note: `مرتجع من فاتورة #${sale.saleNo}`
    });
  }

  const ret = {
    id: uid("ret"),
    retNo,
    saleId: sale.id,
    saleNo: sale.saleNo,
    createdAt,
    items: items.map(x=>({productId:x.productId, qty:x.qty})),
    amount,
    refundMethod,
    note
  };

  state.returns.unshift(ret);
  audit("CREATE_RETURN", {retNo, saleNo: sale.saleNo, amount});

  await saveState(state);
  __returnSaleId = "";
  $("#retLinesTbody") && ($("#retLinesTbody").innerHTML = "");
  $("#retSaleBox") && ($("#retSaleBox").textContent = "تم إنشاء المرتجع ✅");
  $("#retNote") && ($("#retNote").value = "");
  renderAll();
}

function renderReturns(){
  const tbody = $("#returnsTbody");
  if(!tbody) return;

  tbody.innerHTML = state.returns.map(r => `
    <tr>
      <td><strong>#${r.retNo}</strong></td>
      <td>#${r.saleNo}</td>
      <td>${formatCurrency(r.amount)}</td>
      <td>${formatDateTime(r.createdAt)}</td>
      <td><button class="btn" data-ret-open="${r.id}">عرض</button></td>
    </tr>
  `).join("") || `<tr><td colspan="5" class="muted">لا توجد مرتجعات.</td></tr>`;

  $$("[data-ret-open]").forEach(b => b.onclick = () => openReturnDetails(b.dataset.retOpen));
}

function openReturnDetails(id){
  const r = state.returns.find(x=>x.id===id);
  if(!r) return;

  openModal(`مرتجع #${r.retNo}`, `
    <div class="muted">فاتورة: #${r.saleNo} • ${formatDateTime(r.createdAt)} • ${escapeHtml(r.refundMethod)}</div>
    <div class="divider"></div>
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>المنتج</th><th>كمية</th></tr></thead>
        <tbody>
          ${r.items.map(it=>{
            const p = state.products.find(x=>x.id===it.productId);
            return `<tr><td>${escapeHtml(p?.name||"-")}</td><td>${it.qty}</td></tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
    <div class="divider"></div>
    <div class="sum-row"><span>المبلغ</span><strong>${formatCurrency(r.amount)}</strong></div>
    <div class="row"><button class="btn" id="retClose">إغلاق</button></div>
  `);

  $("#retClose").onclick = closeModal;
}

/* -------------------- Reports -------------------- */
function computeStats(fromISO, toISO){
  const fromT = new Date(fromISO).getTime();
  const toT   = new Date(toISO).getTime();

  const invoices = state.salesInvoices.filter(inv => {
    const t = new Date(inv.createdAt).getTime();
    return t >= fromT && t <= toT;
  });

  const revenue = invoices.reduce((a,c)=>a + Number(c.total||0), 0);

  // profit approximate using current product cost (simple) OR invoice stored cost (not stored) => current cost.
  const prodMap = new Map(state.products.map(p => [p.id, p]));
  let profit = 0;

  for(const inv of invoices){
    for(const l of inv.lines){
      const p = prodMap.get(l.productId);
      const cost = Number(p?.cost || 0);
      profit += (Number(l.price) - cost) * Number(l.qty);
    }
  }

  // top products by qty
  const counts = {};
  for(const inv of invoices){
    for(const l of inv.lines){
      counts[l.name] = (counts[l.name] || 0) + Number(l.qty);
    }
  }
  const top = Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0, 8);

  return { invoicesCount: invoices.length, revenue, profit, top };
}

function runReport(){
  let range = $("#repRange")?.value || "today";
  let from = "";
  let to = "";

  if(range === "today"){
    const d = new Date();
    from = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0,0,0).toISOString();
    to   = new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23,59,59).toISOString();
  }else if(range === "custom"){
    const f = $("#repFrom")?.value;
    const t = $("#repTo")?.value;
    if(!f || !t) return alert("اختر تاريخ البداية والنهاية.");
    from = new Date(f + "T00:00:00").toISOString();
    to   = new Date(t + "T23:59:59").toISOString();
  }else{
    const days = Number(range);
    const end = new Date();
    const start = new Date(Date.now() - days*24*60*60*1000);
    from = new Date(start.getFullYear(), start.getMonth(), start.getDate(), 0,0,0).toISOString();
    to   = new Date(end.getFullYear(), end.getMonth(), end.getDate(), 23,59,59).toISOString();
  }

  const stats = computeStats(from, to);

  $("#repInvCount") && ($("#repInvCount").textContent = String(stats.invoicesCount));
  $("#repRevenue") && ($("#repRevenue").textContent = formatCurrency(stats.revenue));
  $("#repProfit") && ($("#repProfit").textContent = formatCurrency(stats.profit));
  $("#repLowStock") && ($("#repLowStock").textContent = String(lowStockList().length));

  const topT = $("#repTopTbody");
  if(topT){
    topT.innerHTML = stats.top.map(([name, qty]) => `
      <tr><td>${escapeHtml(name)}</td><td><strong>${qty}</strong></td></tr>
    `).join("") || `<tr><td colspan="2" class="muted">لا توجد بيانات.</td></tr>`;
  }

  const burnT = $("#repBurnTbody");
  if(burnT){
    const rows = listProductsWithStock().slice(0, 50).map(p => {
      const b = burnRate(p.id, 14);
      const daysLeft = (b.daysLeft === Infinity) ? "∞" : b.daysLeft.toFixed(1);
      return `
        <tr>
          <td>${escapeHtml(p.name)}</td>
          <td><strong>${b.stock}</strong></td>
          <td>${b.perDay.toFixed(2)}</td>
          <td>${daysLeft}</td>
        </tr>
      `;
    }).join("");
    burnT.innerHTML = rows || `<tr><td colspan="4" class="muted">لا توجد بيانات.</td></tr>`;
  }
}

function wireReportsUI(){
  $("#btnRunReport") && ($("#btnRunReport").onclick = runReport);
  $("#repRange") && ($("#repRange").onchange = () => {
    const isCustom = $("#repRange").value === "custom";
    $("#repFrom").disabled = !isCustom;
    $("#repTo").disabled = !isCustom;
  });

  // defaults
  $("#repFrom") && ($("#repFrom").value = ymd());
  $("#repTo") && ($("#repTo").value = ymd());
}

/* -------------------- POS -------------------- */
let posCart = [];

function posCartTotals(){
  const vatRate = Number(state.settings.vatRate || 0);
  const discount = Number($("#posDiscount")?.value || 0);

  const subtotal = posCart.reduce((a,c)=>a + Number(c.price)*Number(c.qty), 0);
  const vatAmount = (subtotal - discount) * vatRate;
  const total = (subtotal - discount) + vatAmount;
  return { subtotal, discount, vatRate, vatAmount, total };
}

function renderPOS(){
  const tbodyCart = $("#posCartTbody");
  const tbodyProds = $("#posProductsTbody");
  if(!tbodyCart || !tbodyProds) return;

  // products list
  const q = ($("#posSearch")?.value || "").trim().toLowerCase();
  const products = listProductsWithStock()
    .filter(p => !q || p.name.toLowerCase().includes(q) || (p.barcode||"").toLowerCase().includes(q))
    .slice(0, 60);

  tbodyProds.innerHTML = products.map(p => `
    <tr>
      <td>${escapeHtml(p.name)}</td>
      <td>${formatCurrency(p.price)}</td>
      <td><strong>${p.stock}</strong></td>
      <td><button class="btn" data-pos-add="${p.id}">+ إضافة</button></td>
    </tr>
  `).join("") || `<tr><td colspan="4" class="muted">لا توجد منتجات.</td></tr>`;

  $$("[data-pos-add]").forEach(b => b.onclick = () => posAddProduct(b.dataset.posAdd, Number($("#posQty")?.value||1)));

  // cart
  tbodyCart.innerHTML = posCart.map((i, idx) => `
    <tr>
      <td>${escapeHtml(i.name)}</td>
      <td>${formatCurrency(i.price)}</td>
      <td><strong>${i.qty}</strong></td>
      <td>${formatCurrency(i.price*i.qty)}</td>
      <td><button class="btn danger" data-pos-del="${idx}">حذف</button></td>
    </tr>
  `).join("") || `<tr><td colspan="5" class="muted">السلة فارغة.</td></tr>`;

  $$("[data-pos-del]").forEach(b => b.onclick = () => {
    posCart.splice(Number(b.dataset.posDel), 1);
    renderPOS();
  });

  const t = posCartTotals();
  $("#posSubtotal") && ($("#posSubtotal").textContent = formatCurrency(t.subtotal));
  $("#posVat") && ($("#posVat").textContent = formatCurrency(t.vatAmount));
  $("#posTotal") && ($("#posTotal").textContent = formatCurrency(t.total));
}

function posAddProduct(productId, qty=1){
  const p = state.products.find(x=>x.id===productId);
  if(!p) return;

  qty = Number(qty||1);
  if(qty <= 0) return;

  // check stock with in-cart included
  const stock = getStock(productId);
  const inCart = posCart.filter(i=>i.productId===productId).reduce((a,c)=>a+c.qty,0);
  if(qty + inCart > stock) return alert("الكمية أكبر من المتاح.");

  posCart.push({ productId, name:p.name, price:Number(p.price), qty });
  renderPOS();
}

async function posCheckout(){
  if(posCart.length === 0) return alert("السلة فارغة.");

  const customerId = $("#posCustomer")?.value || state.customers[0].id;
  const paymentMethod = $("#posPay")?.value || "CASH";
  const discount = Number($("#posDiscount")?.value || 0);

  try{
    const inv = await createSaleInvoice({
      customerId,
      paymentMethod,
      discount,
      vatRate: state.settings.vatRate,
      lines: posCart
    });

    posCart = [];
    $("#posDiscount") && ($("#posDiscount").value = "0");
    renderAll();
    openSaleInvoice(inv.id);
  }catch(err){
    alert(err.message || "فشل إصدار الفاتورة.");
  }
}

function wirePOSUI(){
  $("#posSearch") && ($("#posSearch").oninput = () => renderPOS());
  $("#btnPosAddFirst") && ($("#btnPosAddFirst").onclick = () => {
    // add first match by search or barcode exact
    const q = ($("#posSearch")?.value || "").trim();
    if(!q) return;

    // barcode exact
    const byCode = state.products.find(p => (p.barcode||"") === q);
    if(byCode){
      posAddProduct(byCode.id, Number($("#posQty")?.value||1));
      $("#posSearch").value = "";
      return;
    }

    const list = listProductsWithStock().filter(p => p.name.toLowerCase().includes(q.toLowerCase()));
    if(list[0]) posAddProduct(list[0].id, Number($("#posQty")?.value||1));
  });

  $("#btnPosClear") && ($("#btnPosClear").onclick = () => { posCart = []; renderPOS(); });
  $("#btnPosCheckout") && ($("#btnPosCheckout").onclick = posCheckout);

  // shortcuts + barcode scanning
  wireBarcodeAndShortcuts();
}

let barcodeBuffer = "";
let barcodeTimer = null;

function wireBarcodeAndShortcuts(){
  window.onkeydown = (e) => {
    const tag = document.activeElement?.tagName?.toLowerCase();
    const inInput = (tag === "input" || tag === "textarea" || tag === "select");

    // shortcuts
    if(e.key === "F2"){
      e.preventDefault();
      $("#posSearch")?.focus();
      return;
    }
    if(e.key === "F9"){
      e.preventDefault();
      $("#btnPosCheckout")?.click();
      return;
    }

    // barcode capture when NOT typing in inputs
    if(inInput) return;

    if(e.key === "Enter"){
      if(barcodeBuffer.length >= 4){
        const code = barcodeBuffer;
        barcodeBuffer = "";
        onBarcodeScanned(code);
      }
      return;
    }

    if(/^[0-9A-Za-z]$/.test(e.key)){
      barcodeBuffer += e.key;
      clearTimeout(barcodeTimer);
      barcodeTimer = setTimeout(()=> barcodeBuffer="", 120);
    }
  };
}

function onBarcodeScanned(code){
  const p = state.products.find(x => (x.barcode||"") === code);
  if(!p) return;
  // ensure POS view is active or add anyway
  posAddProduct(p.id, 1);
}

/* -------------------- Settings -------------------- */
function renderSettings(){
  if(!$("#view-settings")) return;

  $("#setCafeName") && ($("#setCafeName").value = state.settings.cafeName || "");
  $("#setCurrency") && ($("#setCurrency").value = state.settings.currencyLabel || "ر.س");
  $("#setTaxNo") && ($("#setTaxNo").value = state.settings.taxNo || "");
  $("#setVat") && ($("#setVat").value = String(state.settings.vatRate ?? 0.15));
  $("#setAddress") && ($("#setAddress").value = state.settings.address || "");
  $("#setPhone") && ($("#setPhone").value = state.settings.phone || "");
  $("#setEncrypt") && ($("#setEncrypt").checked = !!state.settings.encryption?.enabled);

  $("#btnSaveSettings") && ($("#btnSaveSettings").onclick = async () => {
    state.settings.cafeName = ($("#setCafeName").value||"").trim() || state.settings.cafeName;
    state.settings.currencyLabel = ($("#setCurrency").value||"").trim() || state.settings.currencyLabel;
    state.settings.taxNo = ($("#setTaxNo").value||"").trim();
    state.settings.vatRate = Number($("#setVat").value||0);
    state.settings.address = ($("#setAddress").value||"").trim();
    state.settings.phone = ($("#setPhone").value||"").trim();
    state.settings.encryption = state.settings.encryption || {};
    state.settings.encryption.enabled = !!$("#setEncrypt").checked;

    audit("UPDATE_SETTINGS", {});
    await saveState(state);
    alert("تم حفظ الإعدادات ✅");
    renderAll();
  });

  // backup/import/reset in settings view
  $("#btnBackup") && ($("#btnBackup").onclick = exportBackup);
  $("#btnReset2") && ($("#btnReset2").onclick = resetAll);
  $("#importFile2") && ($("#importFile2").onchange = async (e) => {
    const f = e.target.files?.[0];
    if(!f) return;
    await importBackupFile(f);
    e.target.value = "";
  });
}

/* -------------------- Old Sales View Compatibility --------------------
   If you still use the old "sales" view from v1 index.html (cart UI),
   we keep it working as well (optional). */
let legacyCart = [];

function wireLegacySalesIfExists(){
  if(!$("#view-sales")) return;
  // Fill products select already done by fillProductSelects()

  $("#btnAddToCart") && ($("#btnAddToCart").onclick = () => {
    const pid = $("#saleProduct")?.value;
    const qty = Number($("#saleQty")?.value || 1);
    if(!pid) return;

    const p = state.products.find(x=>x.id===pid);
    if(!p) return;

    const stock = getStock(pid);
    const inCart = legacyCart.filter(i=>i.productId===pid).reduce((a,c)=>a+c.qty,0);
    if(qty + inCart > stock) return alert("الكمية أكبر من المتاح.");

    legacyCart.push({productId: pid, name: p.name, price: Number(p.price), qty});
    renderLegacyCart();
  });

  $("#btnClearCart") && ($("#btnClearCart").onclick = () => { legacyCart = []; renderLegacyCart(); });

  $("#btnCreateInvoice") && ($("#btnCreateInvoice").onclick = async () => {
    const customerName = ($("#saleCustomer")?.value || "").trim() || "عميل كاش";
    const customer = state.customers.find(c=>c.name===customerName) || state.customers[0];
    if(legacyCart.length === 0) return alert("السلة فارغة.");

    try{
      const inv = await createSaleInvoice({
        customerId: customer.id,
        paymentMethod: "CASH",
        discount: 0,
        vatRate: state.settings.vatRate,
        lines: legacyCart
      });
      legacyCart = [];
      $("#saleCustomer") && ($("#saleCustomer").value = "");
      renderAll();
      openSaleInvoice(inv.id);
    }catch(err){
      alert(err.message || "فشل إصدار الفاتورة.");
    }
  });
}

function renderLegacyCart(){
  const tbody = $("#cartTbody");
  if(!tbody) return;

  tbody.innerHTML = legacyCart.map((i, idx) => `
    <tr>
      <td>${escapeHtml(i.name)}</td>
      <td>${formatCurrency(i.price)}</td>
      <td><strong>${i.qty}</strong></td>
      <td>${formatCurrency(i.price*i.qty)}</td>
      <td><button class="btn danger" data-lc-del="${idx}">حذف</button></td>
    </tr>
  `).join("") || `<tr><td colspan="5" class="muted">السلة فارغة.</td></tr>`;

  $("#cartTotal") && ($("#cartTotal").textContent = formatCurrency(legacyCart.reduce((a,c)=>a+c.price*c.qty,0)));

  $$("[data-lc-del]").forEach(b => b.onclick = () => {
    legacyCart.splice(Number(b.dataset.lcDel), 1);
    renderLegacyCart();
  });
}

/* -------------------- Invoices list (old "invoices" view compatibility) -------------------- */
function renderSalesInvoicesList(){
  const tbody = $("#invoicesTbody");
  if(!tbody) return;

  const q = ($("#invoiceSearch")?.value || "").trim().toLowerCase();

  const list = state.salesInvoices.filter(inv => {
    if(!q) return true;
    return String(inv.saleNo).includes(q) || (inv.customerName||"").toLowerCase().includes(q);
  });

  tbody.innerHTML = list.map(inv => `
    <tr>
      <td><strong>#${inv.saleNo}</strong></td>
      <td>${escapeHtml(inv.customerName||"-")}</td>
      <td>${formatCurrency(inv.total)}</td>
      <td>${formatDateTime(inv.createdAt)}</td>
      <td class="row">
        <button class="btn" data-open-sale="${inv.id}">عرض</button>
        <button class="btn" data-print-sale="${inv.id}">طباعة</button>
      </td>
    </tr>
  `).join("") || `<tr><td colspan="5" class="muted">لا توجد فواتير.</td></tr>`;

  $$("[data-open-sale]").forEach(b => b.onclick = () => openSaleInvoice(b.dataset.openSale));
  $$("[data-print-sale]").forEach(b => b.onclick = () => printSaleInvoice(b.dataset.printSale));
}

/* -------------------- Main Render -------------------- */
function fillAllSelects(){
  fillProductSelects();
  fillSupplierSelect();
  fillCustomerSelects();
}

function wireButtonsOnce(){
  // products
  $("#btnAddProduct") && ($("#btnAddProduct").onclick = () => openProductForm());
  $("#productSearch") && ($("#productSearch").oninput = () => renderProducts());

  // reports/settings/purchases/returns/pos
  wirePurchasesUI();
  wireReturnsUI();
  wireReportsUI();
  wirePOSUI();
  wireLegacySalesIfExists();

  // top buttons
  wireTopButtons();

  // alerts button (if exists)
  $("#btnAlerts") && ($("#btnAlerts").onclick = () => {
    const lows = lowStockList();
    openModal("تنبيهات المخزون", lows.length ? `
      <div class="alerts">
        ${lows.map(p => `
          <div class="alert">
            <div class="alert-title">⚠️ ${escapeHtml(p.name)}</div>
            <div class="alert-sub">المتاح: <strong>${p.stock}</strong> • حد التنبيه: ${p.reorderLevel}</div>
          </div>
        `).join("")}
      </div>
    ` : `<div class="muted">لا توجد تنبيهات ✅</div>`);
  });

  // invoices search (old view)
  $("#invoiceSearch") && ($("#invoiceSearch").oninput = () => renderSalesInvoicesList());
}

let __wired = false;

function renderAll(){
  fillAllSelects();

  renderDashboard();
  renderProducts();
  renderMovements();
  renderCustomers();
  renderSuppliers();
  renderPOCart();
  renderPOList();
  renderGRNList();
  renderPurchaseInvoices();
  renderReturns();
  renderSettings();
  renderPOS();

  renderLegacyCart();
  renderSalesInvoicesList();

  updateLowStockBadge();
}

/* -------------------- Boot -------------------- */
(async function boot(){
  acquireLock();
  state = await loadState();

  // ensure UI pages exist
  ensureExtraUI();

  if(!__wired){
    wireButtonsOnce();
    __wired = true;
  }

  // initial report default enable/disable custom fields
  if($("#repRange")){
    const isCustom = $("#repRange").value === "custom";
    $("#repFrom").disabled = !isCustom;
    $("#repTo").disabled = !isCustom;
  }

  // seed: if no stock ledger entries, add starting stock
  if(!state.inventoryLedger?.length){
    const t = state.meta.createdAt || nowISO();
    for(const p of state.products){
      state.inventoryLedger.unshift({
        id: uid("led"),
        createdAt: t,
        productId: p.id,
        type: "IN",
        qty: 20,
        refType: "SEED",
        refId: "seed",
        note: "رصيد افتتاحي"
      });
    }
    await saveState(state);
  }

  renderAll();
})();
