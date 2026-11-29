// ============================================================
// BASIS PENGETAHUAN & MESIN INFERENSI FORWARD CHAINING (R1-R13)
// ============================================================

const faktaDeskripsi = {
  G01: "Pengirim Tidak Dikenal (G01)",
  G02: "Lampiran Berkas .apk (G02)",
  G03: "Tautan (Link) Mencurigakan (G03)",
  G04: "Mengatasnamakan Instansi Resmi (G04)",
  G05: "Meminta Data Sensitif / OTP (G05)",
  G06: "Kalimat Mendesak / Mengancam (G06)",
  G07: "Tawaran Hadiah / Lowongan Fiktif (G07)",
  G08: "Meminta Transfer Uang di Awal (G08)",
  G09: "Scan QRIS / Tautkan Perangkat (G09)",
  G10: "Investasi / Pinjol Ilegal (G10)"
};

const hasilPengetahuan = {
  M01: {
    level: "danger",
    badge: "RISIKO SANGAT TINGGI | M01",
    title: "Malware Sniffing (Aplikasi Berbahaya .APK)",
    desc: "Pesan terindikasi menyebarkan file aplikasi Android (.apk) modifikasi yang dirancang untuk mencuri akses SMS, notifikasi perbankan, dan kode OTP di ponsel korban.",
    solution: "JANGAN PERNAH mengunduh atau menginstal berkas .apk dari pesan. Segera hapus pesan tersebut dan blokir nomor pengirim."
  },
  M02: {
    level: "danger",
    badge: "RISIKO TINGGI | M02",
    title: "Phishing Website (Pencurian Kredensial)",
    desc: "Pesan mengarahkan Anda ke situs palsu menyerupai halaman login resmi bank, platform digital, atau dompet kripto untuk mencuri PIN, kata sandi, seed phrase, dan kode OTP Anda.",
    solution: "Jangan mengeklik tautan apa pun di dalam pesan. Selalu periksa informasi akun hanya melalui aplikasi resmi atau situs web resmi yang Anda ketik sendiri alamatnya."
  },
  M03: {
    level: "warning",
    badge: "WASPADA | M03",
    title: "Social Engineering (Rekayasa Sosial)",
    desc: "Pelaku memanfaatkan kepanikan, rasa takut, atau kepatuhan terhadap otoritas agar korban menuruti instruksi tanpa berpikir panjang.",
    solution: "Tetap tenang dan jangan terburu-buru. Lakukan konfirmasi langsung ke call center resmi instansi terkait (seperti Halo BCA 1500888 atau BRI 14017) sebelum bertindak."
  },
  M04: {
    level: "warning",
    badge: "WASPADA | M04",
    title: "Scamming (Penipuan Hadiah / Giveaway / Lowongan Fiktif)",
    desc: "Pesan menggunakan iming-iming hadiah undian, giveaway/airdrop kripto palsu, atau keuntungan finansial tidak wajar untuk memancing korban mengirimkan uang deposit atau menghubungkan dompet digital.",
    solution: "Abaikan tawaran tersebut. Undian, giveaway, maupun rekrutmen kerja yang sah tidak pernah meminta transfer biaya administrasi, deposit, atau otorisasi dompet di awal."
  },
  M05: {
    level: "safe",
    badge: "INDIKASI RENDAH | M05",
    title: "Pesan Cenderung Aman (Tidak Terindikasi Modus Berbahaya)",
    desc: "Berdasarkan indikator yang Anda pilih, pesan tidak memuat ciri teknis penipuan berbahaya seperti berkas .apk, tautan phishing, QRIS palsu, maupun permintaan transfer.",
    solution: "Tetap jaga kewaspadaan digital. Jangan pernah membagikan kode OTP, PIN, atau kata sandi kepada siapa pun meskipun mengaku dari pihak resmi."
  },
  M06: {
    level: "warning",
    badge: "WASPADA | M06",
    title: "Quishing QRIS & Investasi / Pinjol Ilegal",
    desc: "Pesan terindikasi memanfaatkan kode QRIS palsu (untuk menyedot saldo e-wallet/rekening), pengambilalihan akun pesan instan, atau penawaran investasi kripto/pinjaman daring ilegal tanpa izin OJK.",
    solution: "JANGAN memindai kode QRIS untuk klaim hadiah/refund (QRIS hanya untuk pembayaran keluar), jangan tautkan perangkat WhatsApp ke pihak asing, dan cek legalitas lembaga keuangan melalui Kontak OJK 157."
  },
  PARTIAL: {
    level: "warning",
    badge: "PERLU VERIFIKASI | PARSIAL",
    title: "Indikasi Mencurigakan (Pola Parsial)",
    desc: "Kombinasi ciri yang Anda pilih mengandung elemen berisiko, namun belum membentuk pola aturan spesifik secara penuh. Pesan tetap berpotensi merupakan upaya penipuan.",
    solution: "Hindari mengeklik tautan atau membalas pesan sebelum memverifikasi kebenaran pengirim melalui kanal komunikasi resmi."
  }
};

// Definisi Eksplisit 13 Production Rules untuk Inferensi & Explanation Facility
const productionRules = [
  {
    id: "R1",
    required: ["G01", "G02"],
    forbidden: [],
    target: "M01",
    label: "Malware Sniffing via APK Berbahaya"
  },
  {
    id: "R7",
    required: ["G01", "G02", "G04"],
    forbidden: [],
    target: "M01",
    label: "Malware APK Berkedok Resi / Instansi"
  },
  {
    id: "R2",
    required: ["G01", "G03", "G05"],
    forbidden: [],
    target: "M02",
    label: "Phishing Website Pencurian Kredensial"
  },
  {
    id: "R3",
    required: ["G01", "G04", "G06", "G03"],
    forbidden: [],
    target: "M02",
    label: "Phishing Website Berkedok Instansi"
  },
  {
    id: "R8",
    required: ["G01", "G03", "G04", "G05"],
    forbidden: [],
    target: "M02",
    label: "Phishing OTP Berkedok Layanan Resmi"
  },
  {
    id: "R4",
    required: ["G01", "G04", "G06"],
    forbidden: ["G02", "G03"],
    target: "M03",
    label: "Social Engineering (Rekayasa Sosial)"
  },
  {
    id: "R9",
    required: ["G01", "G04", "G06", "G08"],
    forbidden: ["G02", "G03"],
    target: "M03",
    label: "Social Engineering Pemerasan / Darurat"
  },
  {
    id: "R5",
    required: ["G01", "G07", "G08"],
    forbidden: [],
    target: "M04",
    label: "Scamming Hadiah / Lowongan Fiktif"
  },
  {
    id: "R10",
    required: ["G01", "G03", "G07"],
    forbidden: [],
    target: "M04",
    label: "Scamming Hadiah / Giveaway / Bansos via Tautan"
  },
  {
    id: "R11",
    required: ["G01", "G09"],
    forbidden: [],
    target: "M06",
    label: "Quishing QRIS / Pengambilalihan Akun"
  },
  {
    id: "R12",
    required: ["G01", "G10", "G08"],
    forbidden: [],
    target: "M06",
    label: "Investasi Bodong / Pinjol Ilegal Berbasis Deposit"
  },
  {
    id: "R13",
    required: ["G01", "G03", "G10"],
    forbidden: [],
    target: "M06",
    label: "Tautan Pinjol Ilegal / Investasi Fiktif"
  },
  {
    id: "R6",
    required: [],
    forbidden: ["G02", "G03", "G05", "G08", "G09", "G10"],
    target: "M05",
    label: "Pesan Aman / Tidak Terindikasi"
  }
];

const presets = {
  phishing: ["G01", "G03", "G04", "G05", "G06"],
  apk: ["G01", "G02"],
  scam: ["G01", "G07", "G08"],
  quishing: ["G01", "G09", "G10"]
};

function jalankanForwardChaining(fakta) {
  const has = (kode) => fakta.includes(kode);
  const firedRules = [];
  const evaluations = [];
  let konklusi = null;
  let primaryRuleId = null;

  for (const rule of productionRules) {
    const missingReq = rule.required.filter((code) => !has(code));
    const presentForbidden = rule.forbidden.filter((code) => has(code));
    let isMatched = missingReq.length === 0 && presentForbidden.length === 0;

    if (rule.id === "R6" && konklusi !== null) {
      isMatched = false;
    }

    if (isMatched) {
      firedRules.push(`${rule.id} -> ${rule.target} (${rule.label})`);
      if (!konklusi) {
        konklusi = rule.target;
        primaryRuleId = rule.id;
      }
      evaluations.push({
        id: rule.id,
        target: rule.target,
        label: rule.label,
        fired: true,
        reason: `Terpenuhi seluruh premis (${rule.required.length > 0 ? rule.required.join(" + ") : "tanpa indikator berisiko"})`
      });
    } else {
      const reasons = [];
      if (rule.id === "R6" && konklusi !== null) {
        reasons.push(`Dilewati karena modus risiko (${konklusi}) sudah terdeteksi`);
      } else {
        if (missingReq.length > 0) reasons.push(`Kurang syarat ${missingReq.join(", ")}`);
        if (presentForbidden.length > 0) reasons.push(`Terdapat pengecualian ${presentForbidden.join(", ")}`);
      }
      evaluations.push({
        id: rule.id,
        target: rule.target,
        label: rule.label,
        fired: false,
        reason: reasons.join(" | ")
      });
    }
  }

  if (!konklusi) {
    konklusi = "PARTIAL";
  }

  evaluations.sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)));

  return { konklusi, primaryRuleId, firedRules, evaluations };
}

// ============================================================
// 1. SMART TEXT SCANNER (EKSTRAKSI INDIKATOR + AUTO-RESIZE)
// ============================================================

const rawMessageInput = document.getElementById("rawMessageInput");
const assumeUnknownSender = document.getElementById("assumeUnknownSender");
const scanTextBtn = document.getElementById("scanTextBtn");
const clearTextBtn = document.getElementById("clearTextBtn");
const scannerStatus = document.getElementById("scannerStatus");

function autoResizeTextarea() {
  rawMessageInput.style.height = "auto";
  rawMessageInput.style.height = `${Math.min(rawMessageInput.scrollHeight, 240)}px`;
}

rawMessageInput.addEventListener("input", autoResizeTextarea);

function ekstrakIndikatorDariTeks(teks) {
  const detected = new Set();
  if (assumeUnknownSender.checked) {
    detected.add("G01");
  }

  if (/\.apk\b|aplikasi\s+undangan|instal\s+aplikasi|unduh\s+file/i.test(teks)) {
    detected.add("G02");
  }

  if (
    /(https?:\/\/|www\.|bit\.ly|tinyurl\.com|s\.id|cutt\.ly|t\.me\/|t\.co\/|linktr\.ee|\.[a-z]{2,4}\/[a-z0-9-_]+|\b[a-z0-9-]+\.(xyz|top|site|online|vip|club|info|link|icu|gift|win|bid|buzz|monster|tk|ml)\b)/i.test(teks) ||
    /\b(discrod|dlscord|stearn|binancce)\b/i.test(teks)
  ) {
    detected.add("G03");
  }

  if (
    /\b(bank|bca|bri|bni|mandiri|bsi|cimb|btn|ojk|bi|bank\s+indonesia|pajak|djp|dirjen\s+pajak|polisi|polri|tilang|etle|jne|j&t|jnt|sicepat|anteraja|pos\s+indonesia|ekspedisi|resi|paket|bpjs|komdigi|kemensos|bansos|pln|telkomsel|indosat|xl|discord\s+staff|steam\s+support|binance|elon\s+musk|spacex|tesla)\b/i.test(teks)
  ) {
    detected.add("G04");
  }

  if (
    /\b(otp|pin|password|kata\s+sandi|sandi|cvv|kredensial|kode\s+verifikasi|kode\s+rahasia|nik|nama\s+ibu\s+kandung|seed\s+phrase|recovery\s+phrase|private\s+key|connect\s+wallet)\b/i.test(teks)
  ) {
    detected.add("G05");
  }

  if (
    /\b(blokir|diblokir|permanen|24\s*jam|segera|darurat|terakhir|sanksi|denda|hukum|pidana|penangguhan|nonaktif|dinonaktifkan|kadaluarsa|hangus|peringatan|banned|suspended)\b/i.test(teks)
  ) {
    detected.add("G06");
  }

  if (
    /\b(selamat|pemenang|undian|hadiah|tunai|jackpot|giveaway|airdrop|free\s+nitro|nitro\s+gratis|claim\s+btc|claim\s+eth|usdt|lowongan|loker|kerja\s+paruh\s+waktu|freelance|komisi|bantuan\s+dana|subsidi|cashback)\b/i.test(teks)
  ) {
    detected.add("G07");
  }

  if (
    /\b(transfer|biaya\s+admin|administrasi|pajak\s+hadiah|deposit|top\s*up|pembayaran\s+awal|tebus|ongkir|rekening|dana\s+talangan|rp\.?\s?\d+|send\s+eth|send\s+btc)\b/i.test(teks)
  ) {
    detected.add("G08");
  }

  if (
    /\b(qris|qr\s*code|kode\s*qr|scan\s*qr|pindai\s*qr|tautkan\s*perangkat|linked\s*device|ambil\s*alih\s*akun|verifikasi\s*whatsapp|scan\s+discord\s+qr)\b/i.test(teks)
  ) {
    detected.add("G09");
  }

  if (
    /\b(pinjol|pinjaman\s+online|tanpa\s+bi\s+checking|tanpa\s+slik|langsung\s+cair|cepat\s+cair|bunga\s+rendah|investasi|profit\s+tetap|cuan\s+pasti|titip\s+dana|trading\s+pasti\s+untung|crypto\s+multiplier|double\s+your\s+btc|double\s+your\s+eth)\b/i.test(teks)
  ) {
    detected.add("G10");
  }

  return Array.from(detected);
}

scanTextBtn.addEventListener("click", () => {
  const teks = rawMessageInput.value.trim();
  if (!teks) {
    scannerStatus.textContent = "Tempel teks pesan terlebih dahulu.";
    scannerStatus.classList.remove("found");
    rawMessageInput.focus();
    return;
  }

  const hasilEkstraksi = ekstrakIndikatorDariTeks(teks);
  checkboxes.forEach((cb) => {
    cb.checked = hasilEkstraksi.includes(cb.value);
  });
  updateCounter();

  scannerStatus.textContent = `Terdeteksi ${hasilEkstraksi.length} indikator (${hasilEkstraksi.join(", ") || "tidak ada"})`;
  scannerStatus.classList.add("found");

  form.dispatchEvent(new Event("submit"));
});

clearTextBtn.addEventListener("click", () => {
  rawMessageInput.value = "";
  autoResizeTextarea();
  scannerStatus.textContent = "Menunggu teks pesan...";
  scannerStatus.classList.remove("found");
});

// ============================================================
// 2. URL RISK INSPECTOR (PEMINDAI TAUTAN AMAN + DISCORD/CRYPTO)
// ============================================================

const urlInspectorInput = document.getElementById("urlInspectorInput");
const inspectUrlBtn = document.getElementById("inspectUrlBtn");
const urlInspectorStatus = document.getElementById("urlInspectorStatus");
const urlInspectorResult = document.getElementById("urlInspectorResult");

function analisisStrukturUrl(rawInput) {
  let cleanUrl = rawInput.trim();
  if (!cleanUrl) return null;

  // Ekstrak URL jika pengguna tidak sengaja menempel format Markdown [teks](url)
  const markdownMatch = cleanUrl.match(/\[[^\]]*\]\((https?:\/\/[^)]+)\)/i);
  if (markdownMatch) {
    cleanUrl = markdownMatch[1].trim();
  }

  // Hapus tanda kurung siku/sudut atau tanda kutip pembungkus di awal & akhir
  cleanUrl = cleanUrl.replace(/^[\[<("']+|[\]>)"']+$/g, "").trim();

  if (!/^https?:\/\//i.test(cleanUrl)) {
    cleanUrl = "http://" + cleanUrl;
  }

  let parsed;
  try {
    parsed = new URL(cleanUrl);
  } catch (err) {
    return {
      valid: false,
      message: "Format tautan tidak valid. Pastikan Anda menempelkan alamat URL yang lengkap."
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const fullLower = parsed.href.toLowerCase();
  const fullPath = (hostname + parsed.pathname + parsed.search).toLowerCase();
  const flags = [];
  const autoIndicators = new Set();

  const shorteners = [
    "bit.ly", "tinyurl.com", "s.id", "cutt.ly", "t.me", "t.co",
    "rebrand.ly", "shorturl.at", "ow.ly", "is.gd", "rb.gy", "linktr.ee"
  ];
  if (shorteners.some((s) => hostname === s || hostname.endsWith("." + s))) {
    flags.push("Menggunakan layanan pemendek tautan (URL Shortener) yang menyembunyikan alamat tujuan asli.");
    autoIndicators.add("G03");
  }

  const riskyTlds = [
    ".xyz", ".top", ".site", ".online", ".vip", ".club", ".info",
    ".link", ".icu", ".buzz", ".click", ".gq", ".tk", ".ml", ".gift", ".win", ".bid", ".monster"
  ];
  if (riskyTlds.some((tld) => hostname.endsWith(tld))) {
    flags.push(`Menggunakan ekstensi domain berisiko tinggi (${hostname.slice(hostname.lastIndexOf("."))}).`);
    autoIndicators.add("G03");
  }

  const officialDomains = [
    "bca.co.id", "klikbca.com", "bri.co.id", "bni.co.id", "bankmandiri.co.id",
    "bankbsi.co.id", "ojk.go.id", "bi.go.id", "pajak.go.id", "jne.co.id",
    "jet.co.id", "posindonesia.co.id", "bpjs-kesehatan.go.id", "kemensos.go.id",
    "discord.com", "discord.gg", "discordapp.com", "steamcommunity.com", "steampowered.com",
    "binance.com", "coinbase.com", "metamask.io", "indodax.com", "tokocrypto.com"
  ];
  const brandKeywords = [
    "bca", "bri", "bni", "mandiri", "bsi", "ojk", "pajak", "djp", "jne", "jnt",
    "bpjs", "kemensos", "bansos", "tilang", "etle",
    "discord", "discrod", "dlscord", "nitro", "steam", "stearn", "steamcommunity",
    "binance", "binancce", "coinbase", "metamask", "trustwallet", "indodax",
    "elon", "musk", "tesla", "spacex"
  ];
  const isOfficialHost = officialDomains.some((dom) => hostname === dom || hostname.endsWith("." + dom));

  if (!isOfficialHost) {
    const matchedBrand = brandKeywords.find((kw) => hostname.includes(kw));
    if (matchedBrand) {
      flags.push(`Indikasi penyamaran atau pencatutan nama "${matchedBrand}" pada domain tidak resmi (typosquatting).`);
      autoIndicators.add("G03");
    }
  }

  const cryptoGiveawayPatterns = [
    "airdrop", "giveaway", "free-nitro", "nitro-free", "claim-btc", "claim-eth",
    "elon-musk", "musk-event", "crypto-bonus", "usdt", "web3-claim", "mint-free", "wallet-connect"
  ];
  if (!isOfficialHost && cryptoGiveawayPatterns.some((pat) => fullPath.includes(pat))) {
    flags.push("Struktur tautan mengandung pola kampanye giveaway/airdrop kripto palsu yang marak di Discord.");
    autoIndicators.add("G03");
    autoIndicators.add("G07");
  }

  if (!isOfficialHost && /(login|verify|verifikasi|otp|pin|update-akun|blokir|wallet|seed)/i.test(fullPath)) {
    flags.push("Tautan non-resmi mengarah ke halaman verifikasi akun, login, atau otorisasi dompet sensitif.");
    autoIndicators.add("G03");
    autoIndicators.add("G05");
  }

  if (!isOfficialHost && /(pinjol|dana-cepat|profit-tetap|investasi-cuan|trading-vip|crypto-multiplier)/i.test(fullPath)) {
    flags.push("Tautan mengarah ke penawaran investasi kripto atau pinjaman cepat tidak resmi.");
    autoIndicators.add("G03");
    autoIndicators.add("G10");
  }

  if (parsed.protocol === "http:" && /^http:\/\//i.test(cleanUrl)) {
    flags.push("Menggunakan protokol HTTP tidak terenkripsi (bukan HTTPS).");
    autoIndicators.add("G03");
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    flags.push("Menggunakan alamat IP langsung sebagai pengganti nama domain resmi.");
    autoIndicators.add("G03");
  }

  if (fullLower.endsWith(".apk") || fullLower.includes(".apk?")) {
    flags.push("Tautan mengarah langsung ke pengunduhan berkas instalasi Android (.apk).");
    autoIndicators.add("G02");
    autoIndicators.add("G03");
  }

  if ((hostname.match(/-/g) || []).length >= 2 || hostname.split(".").length >= 4) {
    flags.push("Struktur subdomain atau tanda hubung (-) berlebihan yang umum dipakai situs tiruan.");
    autoIndicators.add("G03");
  }

  return {
    valid: true,
    hostname,
    isOfficialHost,
    flags,
    autoIndicators: Array.from(autoIndicators)
  };
}

inspectUrlBtn.addEventListener("click", () => {
  const inputVal = urlInspectorInput.value.trim();
  if (!inputVal) {
    urlInspectorStatus.textContent = "Tempel tautan terlebih dahulu.";
    urlInspectorStatus.classList.remove("found");
    urlInspectorInput.focus();
    return;
  }

  const hasil = analisisStrukturUrl(inputVal);
  urlInspectorResult.classList.remove("hidden", "danger", "warning", "safe");

  if (!hasil.valid) {
    urlInspectorResult.classList.add("warning");
    urlInspectorResult.innerHTML = `<strong>Perhatian:</strong> ${hasil.message}`;
    return;
  }

  if (hasil.flags.length > 0) {
    const detectedList = hasil.autoIndicators;
    if (assumeUnknownSender.checked && !detectedList.includes("G01")) {
      detectedList.unshift("G01");
    }

    urlInspectorResult.classList.add("danger");
    urlInspectorResult.innerHTML = `
      <strong>Terdeteksi ${hasil.flags.length} Anomali pada Domain (<code>${hasil.hostname}</code>):</strong>
      <ul>${hasil.flags.map((f) => `<li>${f}</li>`).join("")}</ul>
    `;
    urlInspectorStatus.textContent = `Tautan berisiko (${detectedList.join(", ")} dicentang)`;
    urlInspectorStatus.classList.add("found");

    checkboxes.forEach((cb) => {
      if (detectedList.includes(cb.value)) cb.checked = true;
    });
    updateCounter();
  } else if (hasil.isOfficialHost) {
    urlInspectorResult.classList.add("safe");
    urlInspectorResult.innerHTML = `<strong>Domain Resmi Terverifikasi (<code>${hasil.hostname}</code>):</strong> Struktur domain utama cocok dengan daftar situs resmi instansi/platform.`;
    urlInspectorStatus.textContent = "Domain resmi teridentifikasi";
    urlInspectorStatus.classList.add("found");
  } else {
    urlInspectorResult.classList.add("warning");
    urlInspectorResult.innerHTML = `<strong>Domain Umum (<code>${hasil.hostname}</code>):</strong> Tidak ditemukan pola pemendek URL atau penyamaran domain terdaftar, namun tetap pastikan keaslian pengirim sebelum mengisi data pribadi atau menghubungkan dompet digital.`;
    urlInspectorStatus.textContent = "Selesai diperiksa";
    urlInspectorStatus.classList.remove("found");
  }
});

// ============================================================
// 3. PHONE NUMBER RISK INSPECTOR (PEMINDAI NOMOR TELEPON)
// ============================================================

const phoneInspectorInput = document.getElementById("phoneInspectorInput");
const inspectPhoneBtn = document.getElementById("inspectPhoneBtn");
const phoneInspectorStatus = document.getElementById("phoneInspectorStatus");
const phoneInspectorResult = document.getElementById("phoneInspectorResult");

function analisisStrukturNomor(rawPhone) {
  const trimmed = rawPhone.trim();
  if (!trimmed) return null;

  // Bersihkan spasi, tanda hubung, dan tanda kurung
  const cleanDigits = trimmed.replace(/[\s\-().]/g, "");

  if (!/^\+?\d{3,16}$/.test(cleanDigits)) {
    return {
      valid: false,
      message: "Format nomor telepon tidak valid. Masukkan angka nomor telepon (contoh: 08123456789, +62812..., atau 1500888)."
    };
  }

  // Database Lokal Call Center Resmi Instansi & Perbankan Indonesia
  const officialCallCenters = {
    "1500888": "Halo BCA (Bank Central Asia)",
    "0211500888": "Halo BCA (Bank Central Asia)",
    "14017": "Contact BRI (Bank Rakyat Indonesia)",
    "1500017": "Contact BRI (Bank Rakyat Indonesia)",
    "14000": "Mandiri Call (Bank Mandiri)",
    "1500046": "BNI Call (Bank Negara Indonesia)",
    "14040": "BSI Call (Bank Syariah Indonesia)",
    "157": "Kontak OJK (Otoritas Jasa Keuangan)",
    "131": "BICARA Bank Indonesia",
    "1500200": "Kring Pajak (Direktorat Jenderal Pajak)",
    "165": "BPJS Kesehatan Care Center",
    "175": "BPJS Ketenagakerjaan",
    "110": "Layanan Darurat Kepolisian RI",
    "112": "Layanan Panggilan Darurat Nasional",
    "123": "Contact Center PLN",
    "147": "Telkom / IndiHome Customer Care",
    "188": "Call Center Telkomsel",
    "02180661888": "Customer Service JNE Express",
    "02180661666": "Call Center J&T Express"
  };

  const normalizedForLookup = cleanDigits.replace(/^\+62/, "0");
  if (officialCallCenters[cleanDigits] || officialCallCenters[normalizedForLookup]) {
    const namaInstansi = officialCallCenters[cleanDigits] || officialCallCenters[normalizedForLookup];
    return {
      valid: true,
      isOfficial: true,
      displayNumber: trimmed,
      instansi: namaInstansi,
      flags: [],
      autoIndicators: []
    };
  }

  const flags = [];
  const autoIndicators = new Set();

  // 1. Cek Nomor Luar Negeri (Bukan 08 / 021 / +62 / 62)
  const isForeign =
    (cleanDigits.startsWith("+") && !cleanDigits.startsWith("+62")) ||
    (!cleanDigits.startsWith("+") && !cleanDigits.startsWith("0") && !cleanDigits.startsWith("62") && cleanDigits.length >= 9);

  if (isForeign) {
    flags.push("Menggunakan kode negara luar Indonesia (nomor internasional/VoIP). Sangat berisiko jika mengaku dari bank, kurir paket, atau instansi lokal.");
    autoIndicators.add("G01");
    autoIndicators.add("G04");
  }

  // 2. Cek Spoofing / Penyamaran Nomor Call Center Resmi di dalam Nomor HP Pribadi
  const callCenterSnippets = [
    { code: "1500888", name: "Halo BCA (1500888)" },
    { code: "14017", name: "Contact BRI (14017)" },
    { code: "14000", name: "Mandiri Call (14000)" },
    { code: "1500046", name: "BNI Call (1500046)" },
    { code: "1500200", name: "Kring Pajak (1500200)" }
  ];

  const isLocalMobile = /^(08|\+628|628)\d+$/.test(cleanDigits);
  if (isLocalMobile) {
    const spoofed = callCenterSnippets.find((item) => cleanDigits.includes(item.code));
    if (spoofed) {
      flags.push(`Indikasi spoofing nomor: menyelipkan angka layanan resmi ${spoofed.name} ke dalam nomor seluler pribadi.`);
      autoIndicators.add("G01");
      autoIndicators.add("G04");
    } else {
      flags.push("Merupakan nomor seluler pribadi (08xx / +628xx). Instansi resmi, perbankan, maupun pajak TIDAK PERNAH menghubungi nasabah menggunakan nomor HP/WhatsApp pribadi.");
      autoIndicators.add("G01");
    }
  }

  // 3. Cek Nomor Palsu Berawalan 1500 / 140 / 0800 yang Panjangnya Tidak Wajar
  if (/^(1500|140|0800)\d+$/.test(cleanDigits) && cleanDigits.length > 8) {
    flags.push("Format nomor menyerupai layanan bebas pulsa/call center tetapi memiliki digit berlebih yang tidak terdaftar resmi.");
    autoIndicators.add("G01");
    autoIndicators.add("G04");
  }

  // Jika lolos semua cek anomali (misal nomor telepon rumah/kantor lokal 021...)
  if (flags.length === 0) {
    flags.push("Nomor telepon tetap/lokal umum. Tetap pastikan nomor tercantum pada situs resmi instansi sebelum memberikan data sensitif.");
    autoIndicators.add("G01");
  }

  return {
    valid: true,
    isOfficial: false,
    displayNumber: trimmed,
    flags,
    autoIndicators: Array.from(autoIndicators)
  };
}

if (inspectPhoneBtn) {
  inspectPhoneBtn.addEventListener("click", () => {
    const phoneVal = phoneInspectorInput.value.trim();
    if (!phoneVal) {
      phoneInspectorStatus.textContent = "Masukkan nomor terlebih dahulu.";
      phoneInspectorStatus.classList.remove("found");
      phoneInspectorInput.focus();
      return;
    }

    const hasilNomor = analisisStrukturNomor(phoneVal);
    phoneInspectorResult.classList.remove("hidden", "danger", "warning", "safe");

    if (!hasilNomor.valid) {
      phoneInspectorResult.classList.add("warning");
      phoneInspectorResult.innerHTML = `<strong>Perhatian:</strong> ${hasilNomor.message}`;
      return;
    }

    if (hasilNomor.isOfficial) {
      phoneInspectorResult.classList.add("safe");
      phoneInspectorResult.innerHTML = `
        <strong>Nomor Layanan Resmi Terverifikasi (<code>${hasilNomor.displayNumber}</code>):</strong>
        Cocok dengan kontak resmi <strong>${hasilNomor.instansi}</strong>. <em>(Catatan: Waspadai jika Anda menerima panggilan masuk dengan tampilan nomor ini karena pelaku kejahatan kadang memalsukan Caller ID; tutup telepon dan hubungi ulang secara manual).</em>
      `;
      phoneInspectorStatus.textContent = "Nomor resmi teridentifikasi";
      phoneInspectorStatus.classList.add("found");
    } else {
      const hasHighRisk = hasilNomor.autoIndicators.includes("G04");
      phoneInspectorResult.classList.add(hasHighRisk ? "danger" : "warning");
      phoneInspectorResult.innerHTML = `
        <strong>Hasil Analisis Nomor (<code>${hasilNomor.displayNumber}</code>):</strong>
        <ul>${hasilNomor.flags.map((f) => `<li>${f}</li>`).join("")}</ul>
        <div style="margin-top: 6px; font-size: 0.85rem;">
          Cek riwayat laporan penipuan nomor ini di kanal resmi Komdigi:
          <a href="https://aduannomor.id" target="_blank" rel="noopener noreferrer" style="font-weight: 600; text-decoration: underline;">AduanNomor.id</a>
        </div>
      `;
      phoneInspectorStatus.textContent = `Nomor dianalisis (${hasilNomor.autoIndicators.join(", ")} dicentang)`;
      phoneInspectorStatus.classList.add("found");

      checkboxes.forEach((cb) => {
        if (hasilNomor.autoIndicators.includes(cb.value)) cb.checked = true;
      });
      updateCounter();
    }
  });
}

// ============================================================
// 4. INTERAKSI FORM, EXPLANATION FACILITY, SHARE WA, PDF & RIWAYAT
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
let lastDiagnosisPayload = null;

function updateCounter() {
  const count = document.querySelectorAll('input[name="gejala"]:checked').length;
  selectedCounter.textContent = `${count} indikator dipilih`;
}

checkboxes.forEach((cb) => cb.addEventListener("change", updateCounter));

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

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const faktaTerpilih = Array.from(document.querySelectorAll('input[name="gejala"]:checked')).map((el) => el.value);

  if (faktaTerpilih.length === 0) {
    alert("Pilih minimal satu indikator ciri pesan terlebih dahulu sebelum melakukan analisis.");
    return;
  }

  const { konklusi, primaryRuleId, firedRules, evaluations } = jalankanForwardChaining(faktaTerpilih);
  const data = hasilPengetahuan[konklusi];

  lastDiagnosisPayload = {
    konklusi,
    badge: data.badge,
    title: data.title,
    desc: data.desc,
    solution: data.solution,
    fakta: faktaTerpilih.map((kode) => faktaDeskripsi[kode]).join(", ")
  };

  resultBox.className = `result-card ${data.level}`;
  document.getElementById("riskBadge").textContent = data.badge;
  document.getElementById("modusTitle").textContent = data.title;
  document.getElementById("modusDesc").textContent = data.desc;
  document.getElementById("modusSolution").textContent = data.solution;

  const nowStr = new Date().toLocaleString("id-ID", {
    dateStyle: "medium",
    timeStyle: "short"
  });
  document.getElementById("printTimestamp").textContent = `Waktu Pemeriksaan: ${nowStr}`;

  const flowChainEl = document.getElementById("inferenceFlowChain");
  const ruleChipText = primaryRuleId ? `Aturan ${primaryRuleId}` : "Evaluasi Parsial";
  flowChainEl.innerHTML = `
    <span class="flow-chip">Working Memory [${faktaTerpilih.join(", ")}]</span>
    <span class="flow-arrow">&rarr;</span>
    <span class="flow-chip rule">${ruleChipText}</span>
    <span class="flow-arrow">&rarr;</span>
    <span class="flow-chip conclusion">Konklusi [${konklusi}]</span>
  `;

  document.getElementById("traceFacts").textContent = lastDiagnosisPayload.fakta;

  document.getElementById("traceRules").textContent =
    firedRules.length > 0
      ? firedRules.join(" | ")
      : "Tidak ada aturan penuh yang terpicu (evaluasi parsial).";

  const evalListEl = document.getElementById("ruleEvaluationList");
  const toggleLogBtn = document.getElementById("toggleRuleLogBtn");
  toggleLogBtn.textContent = "Tampilkan Semua Aturan";
  toggleLogBtn.setAttribute("aria-expanded", "false");

  evalListEl.innerHTML = evaluations
    .map(
      (ev) => `
      <li class="rule-eval-item ${ev.fired ? "fired" : "unfired collapsed"}">
        <div class="eval-left">
          <span class="eval-code">${ev.id}</span>
          <div>
            <strong>${ev.label}</strong> (${ev.target})<br />
            <span style="color: var(--ink-secondary);">${ev.reason}</span>
          </div>
        </div>
        <span class="eval-status ${ev.fired ? "active" : "inactive"}">${ev.fired ? "AKTIF (FIRED)" : "TIDAK TERPENUHI"}</span>
      </li>
    `
    )
    .join("");

  resultBox.classList.remove("hidden");
  resultBox.scrollIntoView({ behavior: "smooth", block: "nearest" });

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

document.getElementById("toggleRuleLogBtn").addEventListener("click", (e) => {
  const btn = e.currentTarget;
  const unfiredItems = document.querySelectorAll(".rule-eval-item.unfired");
  const isExpanding = btn.getAttribute("aria-expanded") === "false";

  unfiredItems.forEach((item) => {
    item.classList.toggle("collapsed", !isExpanding);
  });

  btn.setAttribute("aria-expanded", String(isExpanding));
  btn.textContent = isExpanding ? "Sembunyikan Aturan Tidak Aktif" : "Tampilkan Semua Aturan";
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

// Reset Form (termasuk reset Pemindai Nomor Telepon)
resetBtn.addEventListener("click", () => {
  form.reset();
  rawMessageInput.value = "";
  autoResizeTextarea();
  urlInspectorInput.value = "";
  scannerStatus.textContent = "Menunggu teks pesan...";
  scannerStatus.classList.remove("found");
  urlInspectorStatus.textContent = "Siap memeriksa tautan";
  urlInspectorStatus.classList.remove("found");
  urlInspectorResult.classList.add("hidden");

  if (phoneInspectorInput) {
    phoneInspectorInput.value = "";
    phoneInspectorStatus.textContent = "Siap memeriksa nomor";
    phoneInspectorStatus.classList.remove("found");
    phoneInspectorResult.classList.add("hidden");
  }

  updateCounter();
  resultBox.classList.add("hidden");
});

// Bagikan Kartu Peringatan Siap Kirim ke WhatsApp (CekAman ID)
const shareWaBtn = document.getElementById("shareWaBtn");
const shareWaText = document.getElementById("shareWaText");

shareWaBtn.addEventListener("click", () => {
  if (!lastDiagnosisPayload) return;

  const pesanWa = [
    `*PERINGATAN KEAMANAN DIGITAL | CekAman ID*`,
    `Status: *${lastDiagnosisPayload.badge}*`,
    `Modus: *${lastDiagnosisPayload.title}*`,
    ``,
    `*Ciri yang Ditemukan:*`,
    `${lastDiagnosisPayload.fakta}`,
    ``,
    `*Penjelasan:*`,
    `${lastDiagnosisPayload.desc}`,
    ``,
    `*Langkah Pencegahan:*`,
    `${lastDiagnosisPayload.solution}`,
    ``,
    `Kanal Aduan Resmi: OJK 157 (iasc.ojk.go.id) | CekRekening.id | AduanNomor.id`
  ].join("\n");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(pesanWa).catch(() => {});
  }

  shareWaText.textContent = "Membuka WA...";
  setTimeout(() => {
    shareWaText.textContent = "Bagikan ke WA";
  }, 2200);

  const waUrl = `https://wa.me/?text=${encodeURIComponent(pesanWa)}`;
  window.open(waUrl, "_blank", "noopener,noreferrer");
});

// Salin Ringkasan Hasil
const copyResultBtn = document.getElementById("copyResultBtn");
const copyBtnText = document.getElementById("copyBtnText");

copyResultBtn.addEventListener("click", () => {
  const title = document.getElementById("modusTitle").textContent;
  const desc = document.getElementById("modusDesc").textContent;
  const sol = document.getElementById("modusSolution").textContent;
  const facts = document.getElementById("traceFacts").textContent;

  const teksSalin = `[Hasil Analisis CekAman ID]\nDiagnosa: ${title}\nIndikator: ${facts}\nKeterangan: ${desc}\nSaran Tindakan: ${sol}`;

  navigator.clipboard.writeText(teksSalin).then(() => {
    copyBtnText.textContent = "Tersalin!";
    setTimeout(() => {
      copyBtnText.textContent = "Salin Hasil";
    }, 2000);
  });
});

// Cetak / Simpan Laporan Hasil Analisis (Print-to-PDF)
document.getElementById("printResultBtn").addEventListener("click", () => {
  window.print();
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

// Scroll-Progress Ring + Back to Top
const backToTopBtn = document.getElementById("backToTopBtn");
const progressRingFill = document.getElementById("progressRingFill");
const ringCircumference = 2 * Math.PI * 19;

function updateScrollProgress() {
  const scrollTop = window.scrollY;
  const docHeight = document.documentElement.scrollHeight - window.innerHeight;
  const progress = docHeight > 0 ? Math.min(scrollTop / docHeight, 1) : 0;
  const offset = ringCircumference - progress * ringCircumference;

  progressRingFill.style.strokeDashoffset = offset;

  if (scrollTop > 260) {
    backToTopBtn.classList.add("show");
  } else {
    backToTopBtn.classList.remove("show");
  }
}

window.addEventListener("scroll", updateScrollProgress, { passive: true });
updateScrollProgress();

backToTopBtn.addEventListener("click", () => {
  window.scrollTo({ top: 0, behavior: "smooth" });
});