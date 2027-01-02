(() => {
  "use strict";

  const root = document.documentElement;
  const isZh = root.dataset.defaultLang === "zh" || (root.lang || "").toLowerCase().startsWith("zh");

  const themeBtn = document.getElementById("themeBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem("lin-doc-theme", next); } catch {}
    });
  }

  const menuBtn = document.getElementById("menuBtn");
  const mainNav = document.getElementById("mainNav");
  if (menuBtn && mainNav) {
    menuBtn.addEventListener("click", () => {
      const open = mainNav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    mainNav.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        mainNav.classList.remove("open");
        menuBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  const toast = document.getElementById("toast");
  let toastTimer = null;
  function showToast(msg) {
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.add("show");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 1800);
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch {}
      ta.remove();
    }
    if (btn) {
      btn.classList.add("copied");
      setTimeout(() => btn.classList.remove("copied"), 1500);
    }
    showToast(isZh ? "已复制到剪贴板" : "Copied to clipboard");
  }

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const text = btn.getAttribute("data-copy");
      if (text) copyText(text, btn);
    });
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-copy-target");
      const el = id ? document.getElementById(id) : null;
      if (el) copyText(el.textContent || "", btn);
    });
  });

  /* Interactive Protocol Proof Block: TLCP 1.1 Dual-Certificate Handshake & Config Inspector */
  const inspector = document.getElementById("tlcpInspector");
  if (!inspector) return;

  const state = {
    suite: "gcm",
    auth: "server",
    mode: "stream",
    limits: "default"
  };

  const flightList = document.getElementById("flightList");
  const flightMeta = document.getElementById("flightMeta");
  const configCode = document.getElementById("inspectorCode");
  const codeTitle = document.getElementById("inspectorFile");

  function renderFlights() {
    const isGcm = state.suite === "gcm";
    const isMtls = state.auth === "mtls";
    const suiteCode = isGcm ? "0xE053 (ECC_SM4_GCM_SM3)" : "0xE013 (ECC_SM4_CBC_SM3)";

    const flights = [
      {
        dir: "C → S",
        cls: "",
        en: `ClientHello (version 0x0101, client_random[32], suite ${suiteCode}, optional SNI)`,
        zh: `ClientHello（版本 0x0101，client_random[32]，套件 ${suiteCode}，可选 SNI）`
      },
      {
        dir: "S → C",
        cls: "s2c",
        en: "ServerHello (0x0101) + Certificate [serverSignCert, serverEncCert] + ServerKeyExchange (SM2 sign over randoms || encCert)",
        zh: "ServerHello (0x0101) + Certificate [签名证, 加密证] + ServerKeyExchange（签名私钥对随机数 || 加密证 SM2 签名）"
      }
    ];

    if (isMtls) {
      flights.push({
        dir: "S → C",
        cls: "s2c",
        en: "CertificateRequest + ServerHelloDone (enforces client dual-cert KeyUsage: digitalSignature + keyEncipherment)",
        zh: "CertificateRequest + ServerHelloDone（强制校验客户端双证 KeyUsage：签名 + 加密分离）"
      });
      flights.push({
        dir: "C → S",
        cls: "",
        en: "Certificate [clientSignCert, clientEncCert] + ClientKeyExchange (48B PreMasterSecret → GM/T 0009 SM2Cipher DER) + CertificateVerify (SM2 transcript sign)",
        zh: "Certificate [客户端签名证, 加密证] + ClientKeyExchange（48B 预主密钥 → GM/T 0009 SM2Cipher DER）+ CertificateVerify（SM2 摘要签名）"
      });
    } else {
      flights.push({
        dir: "S → C",
        cls: "s2c",
        en: "ServerHelloDone (client validates server dual-cert chain, SAN/CN, and strict KeyUsage separation)",
        zh: "ServerHelloDone（客户端校验服务端双证书链、SAN/CN 及严格 KeyUsage 角色分离）"
      });
      flights.push({
        dir: "C → S",
        cls: "",
        en: "ClientKeyExchange (48B PreMasterSecret encrypted under serverEncPubKey → GM/T 0009 SM2Cipher ASN.1 DER)",
        zh: "ClientKeyExchange（用服务端加密证公钥加密 48B 预主密钥并编码为 GM/T 0009 SM2Cipher ASN.1 DER）"
      });
    }

    flights.push({
      dir: "C ↔ S",
      cls: "both",
      en: "ChangeCipherSpec + Finished (12B verify_data via P_SM3 PRF) → Encrypted Application Data + Volatile Zeroize on Close()",
      zh: "ChangeCipherSpec + Finished（P_SM3 PRF 生成 12B verify_data）→ 加密应用数据 + Close() 易失性擦除密钥"
    });

    if (flightList) {
      flightList.innerHTML = flights.map((f) =>
        `<li class="flight-item"><span class="flight-dir ${f.cls}">${f.dir}</span><span>${isZh ? f.zh : f.en}</span></li>`
      ).join("");
    }

    if (flightMeta) {
      const keyDesc = isGcm
        ? (isZh
            ? "密钥块：SM4-128 Key (16B) + 隐式 IV (4B) + 显式 Nonce (8B) + GCM Tag (16B)"
            : "Key Block: SM4-128 Key (16B) + Implicit IV (4B) + Explicit Nonce (8B) + GCM Tag (16B)")
        : (isZh
            ? "密钥块：HMAC-SM3 Key (32B) + SM4-128 Key (16B) + IV (16B) · Lucky-13 恒定时间校验"
            : "Key Block: HMAC-SM3 Key (32B) + SM4-128 Key (16B) + IV (16B) · Lucky-13 Constant-Time MAC");
      const benchDesc = isGcm
        ? (isZh ? "16 KiB 实测：683.7 us · 22.9 MB/s (4 allocs)" : "16 KiB Baseline: 683.7 us · 22.9 MB/s (4 allocs)")
        : (isZh ? "16 KiB 实测：3.9 ms · 4.0 MB/s (4 allocs)" : "16 KiB Baseline: 3.9 ms · 4.0 MB/s (4 allocs)");
      const certDesc = isMtls
        ? (isZh ? "证书数：4 张（双向双证）" : "Certificates: 4 (Mutual Dual-Cert)")
        : (isZh ? "证书数：2 张（服务端双证）" : "Certificates: 2 (Server Dual-Cert)");

      flightMeta.innerHTML = `<span><strong>${keyDesc}</strong></span><span>${benchDesc}</span><span>${certDesc}</span>`;
    }
  }

  function renderCode() {
    const suiteEnum = state.suite === "gcm" ? ".EccSm4GcmSm3" : ".EccSm4CbcSm3";
    const isMtls = state.auth === "mtls";
    const isSans = state.mode === "sansio";
    const isTight = state.limits === "tight";

    const limitsSnippet = isTight
      ? `\tlimits: tlcp.TlcpLimits{\n\t\tmaxRecordPlaintextBytes: 16384\n\t\tmaxRecordCiphertextBytes: 18432\n\t\tmaxHandshakeMessageBytes: 65536\n\t\tmaxCertChainLen: 4\n\t\tmaxCertDerBytes: 16384\n\t\tmaxQueuedBytes: 131072\n\t}\n`
      : `\tlimits: tlcp.TlcpLimits.Default()\n`;

    const mtlsClientFields = isMtls
      ? `\tclientSignCertDer: clientSignCertDer\n\tclientSignKey: clientSignKey32\n\tclientEncCertDer: clientEncCertDer\n\tclientEncKey: clientEncKey32\n`
      : "";

    let code = "";
    if (!isSans) {
      if (codeTitle) codeTitle.textContent = isMtls ? "tlcp_mtls_client.lin" : "tlcp_client.lin";
      code =
`import std.time
import tlcp

let cfg = tlcp.TlcpClientConfig{
\tserverName: "tlcp.example.com"
\trootCas: [rootCaDer]
\tsuites: [${suiteEnum}]
${mtlsClientFields}\treadTimeoutMs: 10000
\twriteTimeoutMs: 10000
${limitsSnippet}}

var stream = try tlcp.TlcpClient.Connect("127.0.0.1", 8443, cfg)
defer { stream.Close() } // sends close_notify + volatile-wipes traffic keys
stream.SetReadTimeout(time.Duration.FromMillis(5000))

try stream.WriteString("GET /health HTTP/1.1\\r\\nHost: tlcp.example.com\\r\\n\\r\\n")
let reply = try stream.Read(4096)
let negotiated = stream.Suite()`;
    } else {
      if (codeTitle) codeTitle.textContent = "tlcp_sansio_handshake.lin";
      code =
`import tlcp

let cfg = tlcp.TlcpClientConfig{
\tserverName: "tlcp.example.com"
\trootCas: [rootCaDer]
\tsuites: [${suiteEnum}]
${mtlsClientFields}${limitsSnippet}}

var hs = try tlcp.TlcpClientHandshake.NewAt(cfg, "tlcp.example.com", nowSec)
defer { hs.Zeroize() }

let clientHelloWire = try hs.Start()
// Transmit clientHelloWire on your custom event loop / smart-socket transport,
// then feed server response bytes until hs.IsComplete() == true:
let nextWire = try hs.Feed(incomingWire.AsSlice())
if hs.IsComplete() {
\tvar session = try hs.TakeEstablished()
\tdefer { session.Zeroize() }
\tlet rec = try session.writeCipher.EncryptRecord(tlcp.CONTENT_APPLICATION_DATA, payload.AsSlice())
}`;
    }

    if (configCode) configCode.textContent = code;
  }

  function update() {
    inspector.querySelectorAll("[data-group][data-val]").forEach((btn) => {
      const g = btn.getAttribute("data-group");
      const v = btn.getAttribute("data-val");
      btn.setAttribute("aria-pressed", String(state[g] === v));
    });
    renderFlights();
    renderCode();
  }

  inspector.querySelectorAll("[data-group][data-val]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const g = btn.getAttribute("data-group");
      const v = btn.getAttribute("data-val");
      if (g && v && Object.prototype.hasOwnProperty.call(state, g)) {
        state[g] = v;
        update();
      }
    });
  });

  update();
})();
