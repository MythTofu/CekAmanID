/* ============================================================
   BASIS PENGETAHUAN (KNOWLEDGE BASE) — CEKAMAN.ID
   ============================================================ */
const FACT_LABELS = {
  G01: "Pengirim tidak dikenal",
  G02: "Lampiran berkas .apk",
  G03: "Tautan mencurigakan",
  G04: "Mengaku instansi resmi",
  G05: "Meminta PIN / OTP / sandi",
  G06: "Kalimat mendesak / mengancam",
  G07: "Tawaran hadiah / lowongan",
  G08: "Meminta transfer / deposit awal",
  G09: "Meminta scan QRIS / tautkan akun",
  G10: "Pinjol ilegal / investasi bodong",
  G11: "Mengaku kerabat / kenalan darurat",
  G12: "Info paket tertahan / tagihan fiktif"
};

const MODUS_CATALOG = {
  M01: {
    code: "M01",
    level: "danger",
    badge: "BAHAYA • MALWARE .APK",
    title: "Malware Sniffing via Berkas .apk",
    desc: "Pesan menyisipkan aplikasi Android (.apk) berkedok undangan, resi, atau tilang untuk menyadap SMS OTP.",
    solution:
      "Jangan unduh atau instal file .apk tersebut. Jika sudah terlanjur diinstal, aktifkan Mode Pesawat, hapus aplikasinya, lalu hubungi bank untuk blokir sementara."
  },
  M02: {
    code: "M02",
    level: "danger",
    badge: "BAHAYA • PHISHING",
    title: "Phishing Website Pencurian Kredensial",
    desc: "Pesan mengarahkan ke situs tiruan untuk mencuri PIN, kata sandi, nomor kartu, atau kode OTP.",
    solution:
      "Jangan klik tautan apa pun dari pesan ini. Selalu buka aplikasi resmi atau ketik alamat situs instansi secara manual di browser."
  },
  M03: {
    code: "M03",
    level: "danger",
    badge: "WASPADA • REKAYASA SOSIAL",
    title: "Social Engineering & Penyamaran (Impersonation)",
    desc: "Pengirim mencatut nama instansi resmi atau menyamar sebagai kerabat/atasan yang meminta bantuan darurat.",
    solution:
      "Jangan langsung mentransfer uang. Hubungi nomor lama kerabat atau call center resmi instansi terkait untuk memastikan kebenarannya."
  },
  M04: {
    code: "M04",
    level: "danger",
    badge: "PENIPUAN • SCAMMING",
    title: "Scamming Hadiah / Lowongan Paruh Waktu",
    desc: "Pesan menjanjikan hadiah undian, bansos, atau komisi kerja yang berujung permintaan transfer biaya atau deposit awal.",
    solution:
      "Abaikan dan blokir nomor pengirim. Undian maupun rekrutmen resmi tidak pernah memungut biaya admin atau deposit."
  },
  M06: {
    code: "M06",
    level: "danger",
    badge: "BAHAYA • QUISHING / PEMBAJAKAN AKUN",
    title: "Quishing QRIS & Pembajakan Akun",
    desc: "Pesan mengarahkan pada pemindaian QRIS palsu berkedok terima dana atau penautan perangkat WhatsApp/Telegram.",
    solution:
      "Memindai QRIS hanya untuk membayar, bukan menerima uang. Jangan pernah memindai kode QR login dari orang lain."
  },
  M07: {
    code: "M07",
    level: "danger",
    badge: "BAHAYA • PINJOL / INVESTASI ILEGAL",
    title: "Pinjol Ilegal & Investasi Bodong",
    desc: "Pesan menawarkan pinjaman dana cepat cair tanpa syarat/izin OJK atau skema titip dana dengan profit tetap tidak wajar.",
    solution:
      "Hindari mengakses tautan maupun mentransfer biaya pencairan. Cek legalitas lembaga keuangan melalui Kontak OJK 157."
  },
  M08: {
    code: "M08",
    level: "danger",
    badge: "BAHAYA • PENIPUAN KURIR / TAGIHAN",
    title: "Penipuan Kurir & Tagihan Fiktif (Smishing)",
    desc: "Pesan mengklaim adanya paket tertahan di kurir/bea cukai atau tunggakan tagihan untuk memancing pembayaran maupun pencurian data.",
    solution:
      "Jangan klik tautan pelacakan atau membayar biaya tebusan. Cek nomor resi dan tagihan langsung melalui aplikasi resmi ekspedisi atau layanan terkait."
  },
  M05: {
    code: "M05",
    level: "safe",
    badge: "AMAN • TIDAK TERINDIKASI MODUS",
    title: "Tidak Ditemukan Pola Penipuan Utama",
    desc: "Pesan tidak memuat berkas .apk, tautan mencurigakan, permintaan OTP, maupun permintaan transfer awal.",
    solution:
      "Tetap terapkan kewaspadaan standar dan jangan pernah membagikan kode OTP, PIN, atau sandi kepada siapa pun."
  },
  PARTIAL: {
    code: "M-PARSIAL",
    level: "warning",
    badge: "PERINGATAN • INDIKASI PARSIAL",
    title: "Terdapat Ciri Mencurigakan (Perlu Verifikasi)",
    desc: "Pesan mengandung elemen berisiko seperti tautan asing atau permintaan data, meski belum membentuk pola penipuan lengkap.",
    solution:
      "Tahan diri sebelum mengeklik tautan atau membalas pesan. Periksa nomor atau rekening pengirim melalui AduanNomor.id dan CekRekening.id."
  }
};

/* 16 Kaidah Produksi (Forward Chaining Rules — Internal Engine) */
const PRODUCTION_RULES = [
  {
    id: "R7",
    conclusion: "M01",
    desc: "malware APK berkedok instansi",
    check: (f) => f.has("G01") && f.has("G02") && f.has("G04")
  },
  {
    id: "R1",
    conclusion: "M01",
    desc: "malware APK dari nomor asing",
    check: (f) => f.has("G01") && f.has("G02")
  },
  {
    id: "R8",
    conclusion: "M02",
    desc: "phishing OTP berkedok instansi",
    check: (f) => f.has("G01") && f.has("G03") && f.has("G04") && f.has("G05")
  },
  {
    id: "R2",
    conclusion: "M02",
    desc: "phishing tautan pencuri kredensial",
    check: (f) => f.has("G01") && f.has("G03") && f.has("G05")
  },
  {
    id: "R3",
    conclusion: "M02",
    desc: "phishing tautan bernada ancaman",
    check: (f) => f.has("G01") && f.has("G04") && f.has("G06") && f.has("G03")
  },
  {
    id: "R11",
    conclusion: "M06",
    desc: "quishing QRIS atau tautkan akun",
    check: (f) => f.has("G01") && f.has("G09")
  },
  {
    id: "R12",
    conclusion: "M07",
    desc: "pinjol ilegal atau investasi berbasis deposit",
    check: (f) => f.has("G01") && f.has("G10") && f.has("G08")
  },
  {
    id: "R13",
    conclusion: "M07",
    desc: "penawaran pinjol ilegal atau investasi fiktif",
    check: (f) => f.has("G01") && f.has("G10")
  },
  {
    id: "R14",
    conclusion: "M08",
    desc: "penipuan paket tertahan atau tagihan via tautan",
    check: (f) => f.has("G01") && f.has("G12") && f.has("G03") && !f.has("G02")
  },
  {
    id: "R15",
    conclusion: "M08",
    desc: "penipuan biaya tebus paket atau tagihan fiktif",
    check: (f) => f.has("G01") && f.has("G12") && f.has("G08") && !f.has("G02")
  },
  {
    id: "R16",
    conclusion: "M03",
    desc: "penyamaran kerabat atau kenalan minta transfer darurat",
    check: (f) => f.has("G01") && f.has("G11") && (f.has("G06") || f.has("G08"))
  },
  {
    id: "R9",
    conclusion: "M03",
    desc: "rekayasa sosial pemerasan atau darurat instansi",
    check: (f) =>
      f.has("G01") &&
      f.has("G04") &&
      f.has("G06") &&
      f.has("G08") &&
      !f.has("G02") &&
      !f.has("G03")
  },
  {
    id: "R4",
    conclusion: "M03",
    desc: "rekayasa sosial intimidasi instansi",
    check: (f) =>
      f.has("G01") &&
      f.has("G04") &&
      f.has("G06") &&
      !f.has("G02") &&
      !f.has("G03")
  },
  {
    id: "R5",
    conclusion: "M04",
    desc: "scamming hadiah dengan biaya awal",
    check: (f) => f.has("G01") && f.has("G07") && f.has("G08")
  },
  {
    id: "R10",
    conclusion: "M04",
    desc: "scamming hadiah atau bansos via tautan",
    check: (f) => f.has("G01") && f.has("G03") && f.has("G07")
  },
  {
    id: "R6",
    conclusion: "M05",
    desc: "tidak ada indikator risiko tinggi",
    check: (f) =>
      !f.has("G02") &&
      !f.has("G03") &&
      !f.has("G05") &&
      !f.has("G08") &&
      !f.has("G09") &&
      !f.has("G10") &&
      !f.has("G11") &&
      !f.has("G12")
  }
];

/* ============================================================
   1. EKSTRAKTOR TEKS PESAN OTOMATIS
   ============================================================ */
function ekstrakFaktaDariTeks(teksMentah, anggapPengirimAsing = true) {
  const teks = (teksMentah || "").trim();
  const lower = teks.toLowerCase();
  const fakta = new Set();

  if (!teks) return fakta;
  if (anggapPengirimAsing) fakta.add("G01");

  if (/\.apk\b|undangan[\s_-]*nikah|surat[\s_-]*tilang|resi[\s_-]*paket/i.test(teks)) {
    fakta.add("G02");
  }

  if (
    /https?:\/\/|www\.|\[[^\]]+\]\([^)]+\)|discord\.(gg|com\/invite)|bit\.ly|tinyurl\.com|s\.id|t\.me\/|\.[a-z]{2,6}\/[a-z0-9_-]+/i.test(
      teks
    )
  ) {
    fakta.add("G03");
  }

  if (
    /\b(bca|bri|bni|mandiri|bsi|btn|cimb|danamon|ojk|bank indonesia|bi|djp|pajak|ditjen pajak|polri|kepolisian|kejaksaan|kpk|kominfo|komdigi|bpjs|pln|telkomsel|jne|j&t|sicepat|anteraja|pos indonesia|dana|ovo|gopay|shopeepay|steam|discord|bea cukai)\b/i.test(
      lower
    )
  ) {
    fakta.add("G04");
  }

  if (
    /\b(otp|kode verifikasi|pin|password|kata sandi|cvv|cvc|nama ibu kandung|nomor kartu|seed phrase|private key|kredensial|login ulang)\b/i.test(
      lower
    )
  ) {
    fakta.add("G05");
  }

  if (
    /\b(diblokir|blokir permanen|suspend|ditangguhkan|segera|maksimal 24 jam|dalam 24 jam|batas waktu|terakhir hari ini|sanksi|pidana|denda|hangus|darurat|wajib verifikasi|butuh cepat|tolong banget)\b/i.test(
      lower
    )
  ) {
    fakta.add("G06");
  }

  if (
    /\b(selamat anda|menang undian|hadiah|giveaway|airdrop|klaim saldo|dana bantuan|bansos|bantuan sosial|kerja paruh waktu|freelance|like dan subscribe|komisi harian|promo code|nitro gratis)\b/i.test(
      lower
    )
  ) {
    fakta.add("G07");
  }

  if (
    /\b(transfer|tf dulu|pinjam dulu|biaya admin|administrasi|pajak hadiah|deposit|top up dulu|isi saldo dulu|tebus|bayar di awal|biaya pengiriman|biaya aktivasi)\b/i.test(
      lower
    )
  ) {
    fakta.add("G08");
  }

  if (
    /\b(qris|scan qr|pindai qr|kode qr|tautkan perangkat|linked devices|qr login|scan barcode)\b/i.test(
      lower
    )
  ) {
    fakta.add("G09");
  }

  if (
    /\b(pinjol|pinjaman online|dana tunai|tanpa bi checking|tanpa agunan|cair dalam 5 menit|profit pasti|untung tetap|investasi bodong|titip dana|slot gacor|judi online|crypto giveaway|btc giveaway)\b/i.test(
      lower
    )
  ) {
    fakta.add("G10");
  }

  if (
    /\b(ganti nomor|nomor baru|simpan nomor|save nomor|ini mama|ini papa|ini ayah|ini ibu|ini kakak|ini adik|saudara|keluarga kecelakaan|ditahan polisi|lagi di kantor polisi)\b/i.test(
      lower
    )
  ) {
    fakta.add("G11");
  }

  if (
    /\b(paket tertahan|gagal kirim|alamat tidak lengkap|kurir gagal|resi|bea cukai|tagihan listrik|token listrik|tunggakan bpjs|pajak kendaraan|e-tilang)\b/i.test(
      lower
    )
  ) {
    fakta.add("G12");
  }

  return fakta;
}

/* ============================================================
   2. INSPEKTOR STRUKTUR URL / TAUTAN
   ============================================================ */
function analisisStrukturUrl(inputMentah) {
  let raw = (inputMentah || "").trim();
  if (!raw) return null;

  const mdMatch = raw.match(/\[[^\]]*\]\(([^)]+)\)/);
  if (mdMatch && mdMatch[1]) {
    raw = mdMatch[1].trim();
  }

  const normalized = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return {
      level: "danger",
      title: "Format Tautan Tidak Valid atau Disamarkan",
      reasons: ["Struktur URL tidak standar dan berpotensi menyembunyikan skrip pengalihan."],
      suggestG03: true
    };
  }

  const host = parsed.hostname.toLowerCase();
  const fullUrl = parsed.href.toLowerCase();
  const reasons = [];
  let riskScore = 0;

  if (parsed.protocol === "http:") {
    reasons.push("Menggunakan protokol HTTP tanpa enkripsi SSL/TLS.");
    riskScore += 1;
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    reasons.push(`Menggunakan alamat IP mentah (${host}) alih-alih domain resmi.`);
    riskScore += 3;
  }

  if (/\.(xyz|top|click|site|online|buzz|icu|vip|club|work|tk|ml|ga|cf|gq|loan|win|bid|stream)$/i.test(host)) {
    reasons.push(`Ekstensi domain .${host.split(".").pop()} sering dipakai situs phishing.`);
    riskScore += 2;
  }

  if (/^(bit\.ly|tinyurl\.com|s\.id|t\.co|cutt\.ly|rb\.gy|shorturl\.at|is\.gd|wa\.me)$/i.test(host)) {
    reasons.push("Menggunakan pemendek tautan yang menyembunyikan alamat tujuan asli.");
    riskScore += 2;
  }

  const brandPatterns = [
    { name: "BCA", regex: /bca/, official: /(^|\.)bca\.co\.id$/ },
    { name: "BRI", regex: /bri/, official: /(^|\.)bri\.co\.id$/ },
    { name: "BNI", regex: /bni/, official: /(^|\.)bni\.co\.id$/ },
    { name: "Mandiri", regex: /mandiri/, official: /(^|\.)bankmandiri\.co\.id$/ },
    { name: "DJP / Pajak", regex: /(pajak|djp)/, official: /(^|\.)pajak\.go\.id$/ },
    { name: "OJK", regex: /ojk/, official: /(^|\.)ojk\.go\.id$/ },
    { name: "DANA", regex: /dana/, official: /(^|\.)dana\.id$/ },
    { name: "JNE", regex: /jne/, official: /(^|\.)jne\.co\.id$/ },
    { name: "Discord", regex: /(discord|dlscord|discorcl|nitro)/, official: /(^|\.)(discord\.com|discord\.gg)$/ },
    { name: "Steam", regex: /(steam|stearn)/, official: /(^|\.)(steampowered\.com|steamcommunity\.com)$/ }
  ];

  for (const b of brandPatterns) {
    if (b.regex.test(host) && !b.official.test(host)) {
      reasons.push(`Domain "${host}" mencatut nama ${b.name}, tetapi bukan domain resminya.`);
      riskScore += 3;
    }
  }

  if (parsed.username || raw.includes("@")) {
    reasons.push("Terdapat karakter '@' di dalam URL untuk mengecoh pembacaan domain.");
    riskScore += 3;
  }

  if (/\.apk(\?|$)/i.test(fullUrl)) {
    reasons.push("Tautan mengarah langsung ke pengunduhan berkas aplikasi (.apk).");
    riskScore += 3;
  }

  if (host.split(".").length >= 4) {
    reasons.push("Memiliki terlalu banyak subdomain bertingkat untuk meniru situs asli.");
    riskScore += 1;
  }

  if (riskScore >= 2) {
    return {
      level: "danger",
      title: `Tautan Berisiko Tinggi (${host})`,
      reasons,
      suggestG03: true
    };
  }

  if (riskScore === 1) {
    return {
      level: "warning",
      title: `Perlu Verifikasi Ekstra (${host})`,
      reasons,
      suggestG03: true
    };
  }

  return {
    level: "safe",
    title: `Struktur Domain Normal (${host})`,
    reasons: [
      "Tidak ditemukan tanda peniruan merek populer maupun ekstensi domain berbahaya."
    ],
    suggestG03: false
  };
}

/* ============================================================
   3. INSPEKTOR NOMOR TELEPON / PENGIRIM
   ============================================================ */
const OFFICIAL_WHITELIST_NUMBERS = {
  "1500888": "Halo BCA (Call Center Resmi Bank BCA)",
  "0211500888": "Halo BCA (Call Center Resmi Bank BCA)",
  "14017": "Contact BRI (Call Center Resmi Bank BRI)",
  "1500017": "Contact BRI (Call Center Resmi Bank BRI)",
  "14000": "Mandiri Call (Call Center Resmi Bank Mandiri)",
  "1500046": "BNI Call (Call Center Resmi Bank BNI)",
  "14040": "BSI Call (Call Center Resmi Bank Syariah Indonesia)",
  "157": "Kontak OJK (Otoritas Jasa Keuangan)",
  "131": "BICARA Bank Indonesia",
  "1500200": "Kring Pajak (Direktorat Jenderal Pajak)",
  "165": "BPJS Kesehatan Care Center",
  "175": "BPJS Ketenagakerjaan Call Center",
  "110": "Layanan Darurat Kepolisian RI",
  "112": "Layanan Darurat Nasional",
  "123": "Contact Center PLN",
  "147": "Telkom / IndiHome Call Center",
  "188": "Call Center Telkomsel",
  "02180661888": "Customer Care JNE Express",
  "02180661666": "Customer Care J&T Express"
};

function analisisStrukturNomor(inputMentah) {
  const raw = (inputMentah || "").trim();
  if (!raw) return null;

  const cleaned = raw.replace(/[\s\-().]/g, "");
  const digitsOnly = cleaned.replace(/^\+/, "");

  if (!/^\d{3,16}$/.test(digitsOnly)) {
    return {
      level: "warning",
      title: "Format Nomor Tidak Dikenali",
      reasons: ["Masukkan nomor telepon yang valid (contoh: 08111500888)."],
      checkG01: false,
      checkG04: false
    };
  }

  const localForm = digitsOnly.startsWith("62") ? "0" + digitsOnly.slice(2) : digitsOnly;

  if (OFFICIAL_WHITELIST_NUMBERS[digitsOnly] || OFFICIAL_WHITELIST_NUMBERS[localForm]) {
    const namaInstansi = OFFICIAL_WHITELIST_NUMBERS[digitsOnly] || OFFICIAL_WHITELIST_NUMBERS[localForm];
    return {
      level: "safe",
      title: `Call Center Resmi: ${namaInstansi}`,
      reasons: [
        "Terdaftar sebagai layanan pelanggan resmi. Instansi resmi tidak pernah meminta PIN atau OTP."
      ],
      checkG01: false,
      checkG04: false
    };
  }

  const spoofPatterns = [
    { code: "1500888", name: "Halo BCA" },
    { code: "14017", name: "Contact BRI" },
    { code: "1500017", name: "Contact BRI" },
    { code: "14000", name: "Mandiri Call" },
    { code: "1500046", name: "BNI Call" },
    { code: "1500200", name: "Kring Pajak" }
  ];

  if (localForm.startsWith("08")) {
    for (const sp of spoofPatterns) {
      if (localForm.includes(sp.code)) {
        return {
          level: "danger",
          title: `Indikasi Spoofing ${sp.name} (${raw})`,
          reasons: [
            `Nomor HP pribadi (${localForm}) menyelipkan angka "${sp.code}" agar tampak seperti call center resmi.`
          ],
          checkG01: true,
          checkG04: true
        };
      }
    }
  }

  if (cleaned.startsWith("+") && !cleaned.startsWith("+62")) {
    return {
      level: "danger",
      title: `Nomor Luar Negeri (${raw})`,
      reasons: [
        "Berasal dari kode negara luar Indonesia. Jika mengaku kurir atau bank lokal, dipastikan penipuan."
      ],
      checkG01: true,
      checkG04: true
    };
  }

  if (/^(1500|140|0800)\d{5,}$/.test(localForm)) {
    return {
      level: "danger",
      title: `Nomor Layanan Palsu (${raw})`,
      reasons: [
        "Meniru awalan call center (1500/140) dengan jumlah digit yang tidak resmi."
      ],
      checkG01: true,
      checkG04: true
    };
  }

  if (localForm.startsWith("08")) {
    return {
      level: "warning",
      title: `Nomor Seluler Pribadi (${raw})`,
      reasons: [
        'Bukan akun bisnis terverifikasi. Cek riwayat laporan nomor ini di <a href="https://aduannomor.id" target="_blank" rel="noopener noreferrer">AduanNomor.id</a>.'
      ],
      checkG01: true,
      checkG04: false
    };
  }

  return {
    level: "warning",
    title: `Nomor Telepon Tetap Lokal (${raw})`,
    reasons: [
      "Nomor telepon area lokal di luar daftar call center nasional. Pastikan kebenarannya sebelum bertransaksi."
    ],
    checkG01: true,
    checkG04: false
  };
}

/* ============================================================
   4. MESIN INFERENSI FORWARD CHAINING & RENDER UI
   ============================================================ */
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("expertForm");
  const checkboxes = Array.from(document.querySelectorAll('input[name="gejala"]'));
  const selectedCounter = document.getElementById("selectedCounter");
  const resetBtn = document.getElementById("resetBtn");

  const rawMessageInput = document.getElementById("rawMessageInput");
  const assumeUnknownSender = document.getElementById("assumeUnknownSender");
  const scanTextBtn = document.getElementById("scanTextBtn");
  const clearTextBtn = document.getElementById("clearTextBtn");

  const urlInspectorInput = document.getElementById("urlInspectorInput");
  const inspectUrlBtn = document.getElementById("inspectUrlBtn");
  const urlInspectorResult = document.getElementById("urlInspectorResult");

  const phoneInspectorInput = document.getElementById("phoneInspectorInput");
  const inspectPhoneBtn = document.getElementById("inspectPhoneBtn");
  const phoneInspectorResult = document.getElementById("phoneInspectorResult");

  const resultBox = document.getElementById("resultBox");
  const riskBadge = document.getElementById("riskBadge");
  const modusTitle = document.getElementById("modusTitle");
  const modusDesc = document.getElementById("modusDesc");
  const modusSolution = document.getElementById("modusSolution");
  const traceFactsList = document.getElementById("traceFactsList");
  const humanExplanationText = document.getElementById("humanExplanationText");
  const ruleTraceOutput = document.getElementById("ruleTraceOutput");
  const printTimestamp = document.getElementById("printTimestamp");

  const shareWaBtn = document.getElementById("shareWaBtn");
  const shareWaText = document.getElementById("shareWaText");
  const copyResultBtn = document.getElementById("copyResultBtn");
  const copyBtnText = document.getElementById("copyBtnText");
  const printResultBtn = document.getElementById("printResultBtn");

  const historyWrapper = document.getElementById("historyWrapper");
  const historyList = document.getElementById("historyList");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");

  const navToggle = document.getElementById("navToggle");
  const navLinks = document.getElementById("navLinks");
  const backToTopBtn = document.getElementById("backToTopBtn");
  const progressRingFill = document.getElementById("progressRingFill");

  let latestSummaryText = "";
  const sessionHistory = [];

  function autoResizeTextarea(el) {
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.max(58, el.scrollHeight)}px`;
  }

  function updateSelectedCounter() {
    const count = checkboxes.filter((cb) => cb.checked).length;
    if (selectedCounter) {
      selectedCounter.textContent = `${count} indikator dipilih`;
    }
  }

  function applyFactsToCheckboxes(factSet) {
    checkboxes.forEach((cb) => {
      cb.checked = factSet.has(cb.value);
    });
    updateSelectedCounter();
  }

  function getCheckedFacts() {
    const facts = new Set();
    checkboxes.forEach((cb) => {
      if (cb.checked) facts.add(cb.value);
    });
    return facts;
  }

  checkboxes.forEach((cb) => cb.addEventListener("change", updateSelectedCounter));

  if (rawMessageInput) {
    rawMessageInput.addEventListener("input", () => autoResizeTextarea(rawMessageInput));
  }

  if (scanTextBtn && rawMessageInput) {
    scanTextBtn.addEventListener("click", () => {
      const text = rawMessageInput.value.trim();
      if (!text) {
        rawMessageInput.focus();
        return;
      }

      const extracted = ekstrakFaktaDariTeks(text, assumeUnknownSender?.checked);
      applyFactsToCheckboxes(extracted);
      jalankanInferensiForwardChaining();
    });
  }

  if (clearTextBtn && rawMessageInput) {
    clearTextBtn.addEventListener("click", () => {
      rawMessageInput.value = "";
      rawMessageInput.style.height = "auto";
    });
  }

  function runUrlInspection() {
    if (!urlInspectorInput || !urlInspectorResult) return;
    const res = analisisStrukturUrl(urlInspectorInput.value);
    if (!res) {
      urlInspectorResult.classList.add("hidden");
      urlInspectorInput.focus();
      return;
    }

    urlInspectorResult.className = `url-result ${res.level}`;
    urlInspectorResult.innerHTML = `
      <strong>${res.title}</strong>
      <ul>${res.reasons.map((r) => `<li>${r}</li>`).join("")}</ul>
    `;
    urlInspectorResult.classList.remove("hidden");

    if (res.suggestG03) {
      const g03Box = checkboxes.find((c) => c.value === "G03");
      if (g03Box && !g03Box.checked) {
        g03Box.checked = true;
        updateSelectedCounter();
      }
    }
  }

  if (inspectUrlBtn) inspectUrlBtn.addEventListener("click", runUrlInspection);
  if (urlInspectorInput) {
    urlInspectorInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runUrlInspection();
      }
    });
  }

  function runPhoneInspection() {
    if (!phoneInspectorInput || !phoneInspectorResult) return;
    const res = analisisStrukturNomor(phoneInspectorInput.value);
    if (!res) {
      phoneInspectorResult.classList.add("hidden");
      phoneInspectorInput.focus();
      return;
    }

    phoneInspectorResult.className = `url-result ${res.level}`;
    phoneInspectorResult.innerHTML = `
      <strong>${res.title}</strong>
      <ul>${res.reasons.map((r) => `<li>${r}</li>`).join("")}</ul>
    `;
    phoneInspectorResult.classList.remove("hidden");

    let changed = false;
    if (res.checkG01) {
      const g01Box = checkboxes.find((c) => c.value === "G01");
      if (g01Box && !g01Box.checked) {
        g01Box.checked = true;
        changed = true;
      }
    }
    if (res.checkG04) {
      const g04Box = checkboxes.find((c) => c.value === "G04");
      if (g04Box && !g04Box.checked) {
        g04Box.checked = true;
        changed = true;
      }
    }
    if (changed) updateSelectedCounter();
  }

  if (inspectPhoneBtn) inspectPhoneBtn.addEventListener("click", runPhoneInspection);
  if (phoneInspectorInput) {
    phoneInspectorInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runPhoneInspection();
      }
    });
  }

  const PRESET_CASES = {
    phishing: {
      text: "Nasabah Yth, akun mobile banking BCA Anda akan diblokir permanen dalam 24 jam. Segera verifikasi PIN dan kode OTP Anda di http://bca-verifikasi-akun.xyz/login",
      url: "http://bca-verifikasi-akun.xyz/login",
      phone: "08111500888"
    },
    apk: {
      text: "Kami mengundang Bapak/Ibu hadir di acara pernikahan kami. Silakan buka lampiran Undangan_Pernikahan_Digital.apk berikut ini.",
      url: "",
      phone: "+6281299887766"
    },
    scam: {
      text: "Selamat Anda menang undian hadiah Rp 25.000.000! Untuk pencairan dana, segera transfer biaya administrasi dan pajak hadiah terlebih dahulu.",
      url: "",
      phone: "085712345678"
    },
    paket: {
      text: "Paket JNE Anda tertahan di gudang karena alamat tidak lengkap. Segera perbarui data pengiriman di http://jne-cek-resi-paket.top/update",
      url: "http://jne-cek-resi-paket.top/update",
      phone: "+14155550199"
    }
  };

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-preset");
      const sample = PRESET_CASES[key];
      if (!sample) return;

      if (rawMessageInput) {
        rawMessageInput.value = sample.text;
        autoResizeTextarea(rawMessageInput);
      }
      if (urlInspectorInput) {
        urlInspectorInput.value = sample.url;
        if (sample.url) runUrlInspection();
        else if (urlInspectorResult) urlInspectorResult.classList.add("hidden");
      }
      if (phoneInspectorInput) {
        phoneInspectorInput.value = sample.phone;
        if (sample.phone) runPhoneInspection();
        else if (phoneInspectorResult) phoneInspectorResult.classList.add("hidden");
      }

      const extracted = ekstrakFaktaDariTeks(sample.text, true);
      applyFactsToCheckboxes(extracted);
      jalankanInferensiForwardChaining();
    });
  });

  function buildNaturalExplanation(primaryConclusion, workingMemory, firedRules) {
    const labels = Array.from(workingMemory)
      .sort()
      .map((code) => FACT_LABELS[code].toLowerCase());

    if (primaryConclusion === "M05") {
      if (labels.length === 0) {
        return "Tidak ada ciri berisiko yang dipilih pada pesan ini, sehingga pesan tergolong aman.";
      }
      return `Meskipun pesan berasal dari ${labels.join(" dan ")}, tidak ditemukan tautan berbahaya, file .apk, maupun permintaan OTP/transfer awal.`;
    }

    if (primaryConclusion === "PARTIAL") {
      return `Pesan memuat ciri berisiko (${labels.join(", ")}), namun kombinasinya belum membentuk pola penipuan utama sehingga tetap perlu diverifikasi.`;
    }

    const patternDescriptions = [...new Set(firedRules.map((r) => r.desc))];
    return `Kombinasi ciri berupa ${labels.join(", ")} mengarah pada pola serangan ${patternDescriptions.join(" serta ")}.`;
  }

  function jalankanInferensiForwardChaining() {
    const workingMemory = getCheckedFacts();
    const firedRules = [];

    PRODUCTION_RULES.forEach((rule) => {
      if (rule.check(workingMemory)) firedRules.push(rule);
    });

    let primaryConclusion = "M05";
    const nonSafeFired = firedRules.filter((r) => r.conclusion !== "M05");

    if (nonSafeFired.length > 0) {
      primaryConclusion = nonSafeFired[0].conclusion;
    } else if (
      workingMemory.has("G02") ||
      workingMemory.has("G03") ||
      workingMemory.has("G05") ||
      workingMemory.has("G08") ||
      workingMemory.has("G09") ||
      workingMemory.has("G10") ||
      workingMemory.has("G11") ||
      workingMemory.has("G12")
    ) {
      primaryConclusion = "PARTIAL";
    } else {
      primaryConclusion = "M05";
    }

    const diag = MODUS_CATALOG[primaryConclusion];
    const nowStr = new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });

    resultBox.className = `result-card ${diag.level}`;
    riskBadge.textContent = diag.badge;
    modusTitle.textContent = diag.title;
    modusDesc.textContent = diag.desc;
    modusSolution.textContent = diag.solution;
    if (printTimestamp) printTimestamp.textContent = `Waktu Pemeriksaan: ${new Date().toLocaleString("id-ID")}`;

    if (traceFactsList) {
      if (workingMemory.size === 0) {
        traceFactsList.innerHTML = `<li>Tidak ada ciri berisiko yang dipilih</li>`;
      } else {
        traceFactsList.innerHTML = Array.from(workingMemory)
          .sort()
          .map(
            (code) =>
              `<li><span class="fact-code-label">${code}</span> ${FACT_LABELS[code]}</li>`
          )
          .join("");
      }
    }

    if (humanExplanationText) {
      humanExplanationText.textContent = buildNaturalExplanation(
        primaryConclusion,
        workingMemory,
        firedRules
      );
    }
        if (ruleTraceOutput) {
      const firedOnly = PRODUCTION_RULES.filter((rule) =>
        rule.check(workingMemory)
      );
      const skippedCount = PRODUCTION_RULES.length - firedOnly.length;

      if (firedOnly.length === 0) {
        ruleTraceOutput.innerHTML = `
          <div class="trace-step false-rule">
            <span class="trace-badge skipped">INFO</span>
            Tidak ada aturan risiko tinggi yang aktif (${PRODUCTION_RULES.length} aturan dievaluasi).
          </div>
        `;
      } else {
        const ruleTraceHtml = firedOnly
          .map((rule) => {
            const conclusionLabel = MODUS_CATALOG[rule.conclusion]
              ? `${rule.conclusion} (${MODUS_CATALOG[rule.conclusion].title})`
              : rule.conclusion;

            return `
              <div class="trace-step">
                <span class="trace-badge fired">FIRED</span>
                <strong>${rule.id}</strong> &rarr; <strong>${conclusionLabel}</strong>
                <div class="trace-desc">Pola: ${rule.desc}</div>
              </div>
            `;
          })
          .join("");

        ruleTraceOutput.innerHTML = `
          ${ruleTraceHtml}
          <div class="trace-summary-note">
            ${firedOnly.length} aturan aktif &bull; ${skippedCount} aturan lainnya tidak terpenuhi (FALSE)
          </div>
        `;
      }
    }


    resultBox.classList.remove("hidden");
    resultBox.scrollIntoView({ behavior: "smooth", block: "nearest" });

    const factPlainText =
      workingMemory.size > 0
        ? Array.from(workingMemory)
            .sort()
            .map((code) => FACT_LABELS[code])
            .join(", ")
        : "Tidak ada ciri berisiko";

    latestSummaryText = [
      `*HASIL VERIFIKASI PESAN — CekAman ID*`,
      `Status: ${diag.badge}`,
      `Diagnosa: ${diag.title}`,
      `Ciri Terdeteksi: ${factPlainText}`,
      `Langkah Pencegahan: ${diag.solution}`
    ].join("\n");

    sessionHistory.unshift({
      level: diag.level,
      title: diag.title,
      time: nowStr
    });
    if (sessionHistory.length > 5) sessionHistory.pop();
    renderSessionHistory();
  }

  function renderSessionHistory() {
    if (!historyWrapper || !historyList) return;
    if (sessionHistory.length === 0) {
      historyWrapper.classList.add("hidden");
      return;
    }

    historyWrapper.classList.remove("hidden");
    historyList.innerHTML = sessionHistory
      .map(
        (item) => `
        <li>
          <div>
            <span class="history-badge ${item.level}">${
          item.level === "danger" ? "BAHAYA" : item.level === "warning" ? "WASPADA" : "AMAN"
        }</span>
            <strong>${item.title}</strong>
          </div>
          <span class="history-time">${item.time}</span>
        </li>
      `
      )
      .join("");
  }

  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      jalankanInferensiForwardChaining();
    });
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      checkboxes.forEach((cb) => (cb.checked = false));
      updateSelectedCounter();
      if (rawMessageInput) {
        rawMessageInput.value = "";
        rawMessageInput.style.height = "auto";
      }
      if (urlInspectorInput) urlInspectorInput.value = "";
      if (urlInspectorResult) urlInspectorResult.classList.add("hidden");
      if (phoneInspectorInput) phoneInspectorInput.value = "";
      if (phoneInspectorResult) phoneInspectorResult.classList.add("hidden");
      if (resultBox) resultBox.classList.add("hidden");
    });
  }

  if (shareWaBtn) {
    shareWaBtn.addEventListener("click", () => {
      if (!latestSummaryText) return;
      const waUrl = `https://api.whatsapp.com/send?text=${encodeURIComponent(latestSummaryText)}`;
      window.open(waUrl, "_blank", "noopener,noreferrer");
      if (shareWaText) {
        shareWaText.textContent = "Membuka WA...";
        setTimeout(() => (shareWaText.textContent = "Bagikan ke WA"), 2000);
      }
    });
  }

  if (copyResultBtn) {
    copyResultBtn.addEventListener("click", async () => {
      if (!latestSummaryText) return;
      try {
        await navigator.clipboard.writeText(latestSummaryText);
        if (copyBtnText) {
          copyBtnText.textContent = "Tersalin!";
          setTimeout(() => (copyBtnText.textContent = "Salin"), 2000);
        }
      } catch {
        alert("Gagal menyalin otomatis. Silakan salin teks secara manual.");
      }
    });
  }

  if (printResultBtn) {
    printResultBtn.addEventListener("click", () => window.print());
  }

  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", () => {
      sessionHistory.length = 0;
      renderSessionHistory();
    });
  }

  document.querySelectorAll(".faq-question").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = btn.closest(".faq-item");
      const isOpen = item.classList.toggle("active");
      btn.setAttribute("aria-expanded", String(isOpen));
    });
  });

  if (navToggle && navLinks) {
    navToggle.addEventListener("click", () => {
      const isOpen = navLinks.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });

    navLinks.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        navLinks.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  const circumference = 2 * Math.PI * 19;
  window.addEventListener("scroll", () => {
    const scrollTop = window.scrollY || document.documentElement.scrollTop;
    const docHeight = document.documentElement.scrollHeight - document.documentElement.clientHeight;
    const progress = docHeight > 0 ? Math.min(scrollTop / docHeight, 1) : 0;

    if (progressRingFill) {
      progressRingFill.style.strokeDashoffset = String(circumference * (1 - progress));
    }
    if (backToTopBtn) {
      backToTopBtn.classList.toggle("show", scrollTop > 280);
    }
  });

  if (backToTopBtn) {
    backToTopBtn.addEventListener("click", () => {
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  }

  updateSelectedCounter();
});