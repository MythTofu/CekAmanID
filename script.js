// ============================================================
// DATA PRATINJAU INTERAKTIF HERO
// ============================================================

const heroPreviews = {
  phishing: {
    sender: "+62 812-99XX-XXXX",
    meta: "Nomor tidak terdaftar di kontak • 09.41",
    html: `<p><mark class="hl-info">Yth. Nasabah, akun M-Banking</mark> Anda akan <mark class="hl-warn">diblokir permanen dalam 24 jam</mark>. Segera lakukan pembaruan data melalui tautan berikut: <mark class="hl-danger">bit.ly/verif-akun-id</mark></p>`,
    annotations: [
      { code: "G01", text: "Pengirim tidak dikenal" },
      { code: "G03", text: "Tautan pemendek URL tidak resmi" },
      { code: "G04", text: "Mengatasnamakan pihak perbankan" },
      { code: "G06", text: "Kalimat intimidasi / mendesak" }
    ],
    ruleLabel: "Kesimpulan (Aturan R3):",
    verdict: "Indikasi Phishing Website (M02)",
    level: "danger"
  },
  apk: {
    sender: "+62 857-41XX-XXXX",
    meta: "Nomor tidak terdaftar di kontak • 14.18",
    html: `<p>Selamat siang, mohon izin mengirimkan <mark class="hl-danger">Surat_Undangan_Resmi.apk</mark> (4.2 MB). Silakan unduh dan instal untuk membuka detail acara.</p>`,
    annotations: [
      { code: "G01", text: "Pengirim tidak dikenal" },
      { code: "G02", text: "Lampiran berkas instalasi .apk" }
    ],
    ruleLabel: "Kesimpulan (Aturan R1):",
    verdict: "Indikasi Malware Sniffing (M01)",
    level: "danger"
  },
  scam: {
    sender: "+62 878-33XX-XXXX",
    meta: "Nomor tidak terdaftar di kontak • 19.05",
    html: `<p>Selamat! Nomor Anda terpilih sebagai <mark class="hl-warn">pemenang undian tunai Rp15.000.000</mark>. Klaim hadiah sekarang dengan <mark class="hl-danger">transfer biaya administrasi Rp250.000</mark>.</p>`,
    annotations: [
      { code: "G01", text: "Pengirim tidak dikenal" },
      { code: "G07", text: "Tawaran hadiah undian fiktif" },
      { code: "G08", text: "Meminta transfer biaya di awal" }
    ],
    ruleLabel: "Kesimpulan (Aturan R5):",
    verdict: "Indikasi Scamming Hadiah (M04)",
    level: "warning"
  }
};

const previewTabs = document.querySelectorAll(".preview-tab");
const previewSender = document.getElementById("previewSender");
const previewMeta = document.getElementById("previewMeta");
const previewBubble = document.getElementById("previewBubble");
const previewAnnotations = document.getElementById("previewAnnotations");
const previewVerdictBox = document.getElementById("previewVerdictBox");
const previewRuleLabel = document.getElementById("previewRuleLabel");
const previewVerdictText = document.getElementById("previewVerdictText");

previewTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    const key = tab.dataset.preview;
    const item = heroPreviews[key];
    if (!item) return;

    previewTabs.forEach((t) => {
      t.classList.remove("active");
      t.setAttribute("aria-selected", "false");
    });
    tab.classList.add("active");
    tab.setAttribute("aria-selected", "true");

    previewSender.textContent = item.sender;
    previewMeta.textContent = item.meta;
    previewBubble.innerHTML = item.html;
    previewAnnotations.innerHTML = item.annotations
      .map(
        (anno) => `
        <div class="anno-row">
          <span class="anno-code">${anno.code}</span>
          <span>${anno.text}</span>
        </div>
      `
      )
      .join("");

    previewRuleLabel.textContent = item.ruleLabel;
    previewVerdictText.textContent = item.verdict;
    previewVerdictBox.className = `preview-verdict ${item.level === "warning" ? "warning" : ""}`.trim();
  });
});

// ============================================================
// BASIS PENGETAHUAN & MESIN INFERENSI FORWARD CHAINING (R1-R10)
// ============================================================

const faktaDeskripsi = {
  G01: "Pengirim Tidak Dikenal (G01)",
  G02: "Lampiran Berkas .apk (G02)",
  G03: "Tautan (Link) Mencurigakan (G03)",
  G04: "Mengatasnamakan Instansi Resmi (G04)",
  G05: "Meminta Data Sensitif / OTP (G05)",
  G06: "Kalimat Mendesak / Mengancam (G06)",
  G07: "Tawaran Hadiah / Lowongan Fiktif (G07)",
  G08: "Meminta Transfer Uang di Awal (G08)"
};

const hasilPengetahuan = {
  M01: {
    level: "danger",
    badge: "RISIKO SANGAT TINGGI • M01",
    title: "Malware Sniffing (Aplikasi Berbahaya .APK)",
    desc: "Pesan terindikasi menyebarkan file aplikasi Android (.apk) modifikasi yang dirancang untuk mencuri akses SMS, notifikasi perbankan, dan kode OTP di ponsel korban.",
    solution: "JANGAN PERNAH mengunduh atau menginstal berkas .apk dari pesan. Segera hapus pesan tersebut dan blokir nomor pengirim."
  },
  M02: {
    level: "danger",
    badge: "RISIKO TINGGI • M02",
    title: "Phishing Website (Pencurian Kredensial)",
    desc: "Pesan mengarahkan Anda ke situs palsu menyerupai halaman login resmi bank atau instansi untuk mencuri PIN, kata sandi, dan kode OTP Anda.",
    solution: "Jangan mengeklik tautan apa pun di dalam pesan. Selalu periksa informasi akun hanya melalui aplikasi resmi atau situs web resmi yang Anda ketik sendiri alamatnya."
  },
  M03: {
    level: "warning",
    badge: "WASPADA • M03",
    title: "Social Engineering (Rekayasa Sosial)",
    desc: "Pelaku memanfaatkan kepanikan, rasa takut, atau kepatuhan terhadap otoritas agar korban menuruti instruksi tanpa berpikir panjang.",
    solution: "Tetap tenang dan jangan terburu-buru. Lakukan konfirmasi langsung ke call center resmi instansi terkait (seperti Halo BCA 1500888 atau BRI 14017) sebelum bertindak."
  },
  M04: {
    level: "warning",
    badge: "WASPADA • M04",
    title: "Scamming (Penipuan Hadiah / Lowongan Fiktif)",
    desc: "Pesan menggunakan iming-iming keuntungan finansial tidak wajar untuk memancing korban mengirimkan sejumlah uang di muka dengan alasan pajak atau deposit.",
    solution: "Abaikan tawaran tersebut. Undian atau rekrutmen kerja yang sah tidak pernah meminta transfer biaya administrasi atau deposit dari peserta."
  },
  M05: {
    level: "safe",
    badge: "INDIKASI RENDAH • M05",
    title: "Pesan Cenderung Aman (Tidak Terindikasi Modus Berbahaya)",
    desc: "Berdasarkan indikator yang Anda pilih, pesan tidak memuat ciri teknis penipuan berbahaya seperti berkas .apk, tautan phishing, permintaan OTP, maupun permintaan transfer.",
    solution: "Tetap jaga kewaspadaan digital. Jangan pernah membagikan kode OTP, PIN, atau kata sandi kepada siapa pun meskipun mengaku dari pihak resmi."
  },
  PARTIAL: {
    level: "warning",
    badge: "PERLU VERIFIKASI • PARSIAL",
    title: "Indikasi Mencurigakan (Pola Parsial)",
    desc: "Kombinasi ciri yang Anda pilih mengandung elemen berisiko, namun belum membentuk pola aturan spesifik secara penuh. Pesan tetap berpotensi merupakan upaya penipuan.",
    solution: "Hindari mengeklik tautan atau membalas pesan sebelum memverifikasi kebenaran pengirim melalui kanal komunikasi resmi."
  }
};

const presets = {
  phishing: ["G01", "G03", "G04", "G05", "G06"],
  apk: ["G01", "G02"],
  scam: ["G01", "G07", "G08"]
};

// Mesin Inferensi Runut Maju (Forward Chaining R1-R10)
function jalankanForwardChaining(fakta) {
  const has = (kode) => fakta.includes(kode);
  const firedRules = [];
  let konklusi = null;

  // R1: IF G01 AND G02 THEN M01
  if (has("G01") && has("G02")) {
    firedRules.push("R1 -> M01 (Malware Sniffing)");
    if (!konklusi) konklusi = "M01";
  }

  // R7: IF G01 AND G02 AND G04 THEN M01
  if (has("G01") && has("G02") && has("G04")) {
    firedRules.push("R7 -> M01 (Malware APK Berkedok Resi/Instansi)");
    if (!konklusi) konklusi = "M01";
  }

  // R2: IF G01 AND G03 AND G05 THEN M02
  if (has("G01") && has("G03") && has("G05")) {
    firedRules.push("R2 -> M02 (Phishing Kredensial)");
    if (!konklusi) konklusi = "M02";
  }

  // R3: IF G01 AND G04 AND G06 AND G03 THEN M02
  if (has("G01") && has("G04") && has("G06") && has("G03")) {
    firedRules.push("R3 -> M02 (Phishing Berkedok Instansi)");
    if (!konklusi) konklusi = "M02";
  }

  // R8: IF G01 AND G03 AND G04 AND G05 THEN M02
  if (has("G01") && has("G03") && has("G04") && has("G05")) {
    firedRules.push("R8 -> M02 (Phishing OTP Berkedok Layanan Resmi)");
    if (!konklusi) konklusi = "M02";
  }

  // R4: IF G01 AND G04 AND G06 AND NOT G02 AND NOT G03 THEN M03
  if (has("G01") && has("G04") && has("G06") && !has("G02") && !has("G03")) {
    firedRules.push("R4 -> M03 (Social Engineering)");
    if (!konklusi) konklusi = "M03";
  }

  // R9: IF G01 AND G04 AND G06 AND G08 AND NOT G02 AND NOT G03 THEN M03
  if (has("G01") && has("G04") && has("G06") && has("G08") && !has("G02") && !has("G03")) {
    firedRules.push("R9 -> M03 (Social Engineering Pemerasan/Darurat)");
    if (!konklusi) konklusi = "M03";
  }

  // R5: IF G01 AND G07 AND G08 THEN M04
  if (has("G01") && has("G07") && has("G08")) {
    firedRules.push("R5 -> M04 (Scamming Hadiah/Loker)");
    if (!konklusi) konklusi = "M04";
  }

  // R10: IF G01 AND G03 AND G07 THEN M04
  if (has("G01") && has("G03") && has("G07")) {
    firedRules.push("R10 -> M04 (Scamming Hadiah/Bansos via Tautan)");
    if (!konklusi) konklusi = "M04";
  }

  // R6: IF NOT G02 AND NOT G03 AND NOT G05 AND NOT G08 THEN M05
  if (!has("G02") && !has("G03") && !has("G05") && !has("G08") && !konklusi) {
    firedRules.push("R6 -> M05 (Pesan Aman)");
    konklusi = "M05";
  }

  if (!konklusi) {
    konklusi = "PARTIAL";
  }

  return { konklusi, firedRules };
}

// ============================================================
// INTERAKSI UI & EVENT LISTENERS
// ============================================================

const form = document.getElementById("expertForm");
const resetBtn = document.getElementById("resetBtn");
const resultBox = document.getElementById("resultBox");
const selectedCounter = document.getElementById("selectedCounter");
const checkboxes = document.querySelectorAll('input[name="gejala"]');

const historyWrapper = document.getElementById("historyWrapper");
const historyList = document.getElementById("historyList");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
let sessionHistory = [];

function updateCounter() {
  const checkedCount = document.querySelectorAll('input[name="gejala"]:checked').length;
  selectedCounter.textContent = `${checkedCount} indikator dipilih`;
}

checkboxes.forEach((cb) => cb.addEventListener("change", updateCounter));

// Tombol Preset Demo
document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.preset;
    const targetCodes = presets[key] || [];
    checkboxes.forEach((cb) => {
      cb.checked = targetCodes.includes(cb.value);
    });
    updateCounter();
    form.dispatchEvent(new Event("submit"));
  });
});

// Submit Form Analisis
form.addEventListener("submit", (e) => {
  e.preventDefault();
  const faktaTerpilih = Array.from(document.querySelectorAll('input[name="gejala"]:checked')).map((el) => el.value);

  if (faktaTerpilih.length === 0) {
    alert("Pilih minimal satu indikator ciri pesan terlebih dahulu sebelum melakukan analisis.");
    return;
  }

  const { konklusi, firedRules } = jalankanForwardChaining(faktaTerpilih);
  const data = hasilPengetahuan[konklusi];

  resultBox.className = `result-card ${data.level}`;
  document.getElementById("riskBadge").textContent = data.badge;
  document.getElementById("modusTitle").textContent = data.title;
  document.getElementById("modusDesc").textContent = data.desc;
  document.getElementById("modusSolution").textContent = data.solution;

  document.getElementById("traceFacts").textContent = faktaTerpilih
    .map((kode) => faktaDeskripsi[kode])
    .join(", ");

  document.getElementById("traceRules").textContent =
    firedRules.length > 0
      ? firedRules.join(" | ")
      : "Tidak ada aturan penuh yang terpicu (evaluasi parsial).";

  resultBox.classList.remove("hidden");
  resultBox.scrollIntoView({ behavior: "smooth", block: "nearest" });

  // Simpan ke Riwayat Sesi
  const waktu = new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
  sessionHistory.unshift({
    kode: konklusi,
    level: data.level,
    title: data.title,
    fakta: faktaTerpilih.join(", "),
    waktu
  });
  renderHistory();
});

function renderHistory() {
  if (sessionHistory.length === 0) {
    historyWrapper.classList.add("hidden");
    return;
  }
  historyWrapper.classList.remove("hidden");
  historyList.innerHTML = sessionHistory
    .slice(0, 5)
    .map(
      (item) => `
      <li>
        <div>
          <span class="history-badge ${item.level}">${item.kode}</span>
          <strong>${item.title}</strong> <span style="color:var(--muted);">(${item.fakta})</span>
        </div>
        <span class="history-time">${item.waktu}</span>
      </li>
    `
    )
    .join("");
}

clearHistoryBtn.addEventListener("click", () => {
  sessionHistory = [];
  renderHistory();
});

// Reset Form
resetBtn.addEventListener("click", () => {
  form.reset();
  updateCounter();
  resultBox.classList.add("hidden");
});

// Salin Ringkasan Hasil
const copyResultBtn = document.getElementById("copyResultBtn");
const copyBtnText = document.getElementById("copyBtnText");

copyResultBtn.addEventListener("click", () => {
  const title = document.getElementById("modusTitle").textContent;
  const desc = document.getElementById("modusDesc").textContent;
  const sol = document.getElementById("modusSolution").textContent;
  const facts = document.getElementById("traceFacts").textContent;

  const teksSalin = `[Hasil Analisis CekAman.id]\nDiagnosa: ${title}\nIndikator: ${facts}\nKeterangan: ${desc}\nSaran Tindakan: ${sol}`;

  navigator.clipboard.writeText(teksSalin).then(() => {
    copyBtnText.textContent = "Tersalin!";
    setTimeout(() => {
      copyBtnText.textContent = "Salin Hasil";
    }, 2000);
  });
});

// Toggle Mobile Menu
const navToggle = document.getElementById("navToggle");
const navLinks = document.getElementById("navLinks");

navToggle.addEventListener("click", () => {
  const isOpen = navLinks.classList.toggle("open");
  navToggle.setAttribute("aria-expanded", isOpen);
});

navLinks.querySelectorAll("a").forEach((link) => {
  link.addEventListener("click", () => {
    navLinks.classList.remove("open");
    navToggle.setAttribute("aria-expanded", "false");
  });
});

// FAQ Accordion
document.querySelectorAll(".faq-question").forEach((btn) => {
  btn.addEventListener("click", () => {
    const item = btn.parentElement;
    const isActive = item.classList.toggle("active");
    btn.setAttribute("aria-expanded", isActive);
  });
});

// ============================================================
// SCROLL-LINKED COMPANION CHARACTER & BACK TO TOP
// ============================================================

const companionWidget = document.getElementById("companionWidget");
const companionBubble = document.getElementById("companionBubble");
const toggleBubbleBtn = document.getElementById("toggleBubbleBtn");
const companionStage = document.getElementById("companionStage");
const companionText = document.getElementById("companionText");
const companionScrollFill = document.getElementById("companionScrollFill");
const companionAvatar = document.getElementById("companionAvatar");
const leftEye = document.getElementById("leftEye");
const rightEye = document.getElementById("rightEye");
const antennaDot = document.getElementById("antennaDot");
const mouthPath = document.getElementById("mouthPath");
const magnifierProp = document.getElementById("magnifierProp");
const backToTopBtn = document.getElementById("backToTopBtn");

const sectionStates = {
  hero: {
    stage: "01 • Siaga",
    text: "Halo! Ada pesan mencurigakan masuk? Scroll ke bawah untuk mulai periksa.",
    eyeColor: "#5eead4",
    antenna: "#136f63",
    mouth: "M27 44C29 45.5 35 45.5 37 44",
    magnifier: "0"
  },
  "cara-kerja": {
    stage: "02 • Alur Penalaran",
    text: "Sistem memakai Forward Chaining: dari ciri pesan menuju kesimpulan modus.",
    eyeColor: "#5eead4",
    antenna: "#136f63",
    mouth: "M27 44C29 45.5 35 45.5 37 44",
    magnifier: "0"
  },
  konsultasi: {
    stage: "03 • Mode Periksa",
    text: "Centang ciri yang sesuai dengan pesan, atau klik contoh kasus di atas!",
    eyeColor: "#fde047",
    antenna: "#eab308",
    mouth: "M28 44.5H36",
    magnifier: "1"
  },
  "basis-pengetahuan": {
    stage: "04 • Basis Pengetahuan",
    text: "Di sini daftar kamus kode (G & M) serta 10 aturan logika (R1–R10) sistem.",
    eyeColor: "#93c5fd",
    antenna: "#2563eb",
    mouth: "M27 44C29 45 35 45 37 44",
    magnifier: "0"
  },
  "pusat-bantuan": {
    stage: "05 • Tindak Lanjut",
    text: "Terlanjur klik link atau transfer? Segera lapor lewat layanan resmi di sini.",
    eyeColor: "#fbbf24",
    antenna: "#d97706",
    mouth: "M27 45C29 43.5 35 43.5 37 45",
    magnifier: "0"
  },
  faq: {
    stage: "06 • Tanya Jawab",
    text: "Semua analisis berjalan lokal di browser Anda—isi pesan tidak disimpan.",
    eyeColor: "#5eead4",
    antenna: "#136f63",
    mouth: "M27 43.5C29.5 46 34.5 46 37 43.5",
    magnifier: "0"
  },
  tentang: {
    stage: "07 • Tentang Sistem",
    text: "CekAman.id membantu literasi keamanan digital secara lokal dan bebas pelacakan.",
    eyeColor: "#5eead4",
    antenna: "#136f63",
    mouth: "M27 43.5C29.5 46 34.5 46 37 43.5",
    magnifier: "0"
  }
};

let currentStageKey = "hero";

function applyCompanionState(key) {
  if (key === currentStageKey) return;
  currentStageKey = key;
  const st = sectionStates[key];
  if (!st) return;

  companionStage.textContent = st.stage;
  companionText.textContent = st.text;
  leftEye.setAttribute("fill", st.eyeColor);
  rightEye.setAttribute("fill", st.eyeColor);
  antennaDot.setAttribute("fill", st.antenna);
  mouthPath.setAttribute("d", st.mouth);
  magnifierProp.setAttribute("opacity", st.magnifier);

  companionAvatar.classList.remove("bounce");
  void companionAvatar.offsetWidth;
  companionAvatar.classList.add("bounce");
}

toggleBubbleBtn.addEventListener("click", () => {
  const minimized = companionBubble.classList.toggle("minimized");
  toggleBubbleBtn.innerHTML = minimized ? "+" : "&minus;";
});

companionAvatar.addEventListener("click", () => {
  companionBubble.classList.remove("minimized");
  toggleBubbleBtn.innerHTML = "&minus;";
  companionAvatar.classList.remove("bounce");
  void companionAvatar.offsetWidth;
  companionAvatar.classList.add("bounce");
});

const trackedSections = [
  "cara-kerja",
  "konsultasi",
  "basis-pengetahuan",
  "pusat-bantuan",
  "faq",
  "tentang"
];

window.addEventListener("scroll", () => {
  const scrollTop = window.scrollY;
  const docHeight = document.documentElement.scrollHeight - window.innerHeight;
  const progress = docHeight > 0 ? Math.min(100, Math.max(0, (scrollTop / docHeight) * 100)) : 0;

  companionScrollFill.style.height = `${progress}%`;

  // Back to Top visibility
  if (scrollTop > 360) {
    backToTopBtn.classList.add("show");
  } else {
    backToTopBtn.classList.remove("show");
  }

  // Determine active section
  const triggerY = scrollTop + window.innerHeight * 0.35;
  let activeKey = "hero";

  for (const id of trackedSections) {
    const el = document.getElementById(id);
    if (el && triggerY >= el.offsetTop) {
      activeKey = id;
    }
  }

  // Jika sudah mentok paling bawah halaman, pastikan tahap terakhir (07 • Tentang Sistem) aktif
  if (scrollTop + window.innerHeight >= document.documentElement.scrollHeight - 24) {
    activeKey = "tentang";
  }

  applyCompanionState(activeKey);
});

backToTopBtn.addEventListener("click", () => {
  window.scrollTo({ top: 0, behavior: "smooth" });
});