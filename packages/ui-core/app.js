import { PqcRuntime } from "./runtime.js";

const runtime = new PqcRuntime();
let activeLicenseToken = "";
let activeLicenseInfo = null;
let lastAddresses = [];
let cbomFindings = [];

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function badgeClass(risk) {
  if (risk === "CRITICAL" || risk === "HIGH") return "badge-crit";
  if (risk === "PQC_READY" || risk === "LOW_LONG_EXPOSURE") return "badge-ok";
  return "badge-warn";
}

function showSecretGuard(errObj, inputToClear) {
  if (inputToClear) {
    inputToClear.value = "";
  }
  $("secretBannerTitle").textContent = `SECRET GUARD TRIGGERED (${errObj.secret_kind || "SENSITIVE_MATERIAL"}) — INPUT CLEARED`;
  $("secretBannerDetail").textContent = errObj.error || "Private key or mnemonic blocked immediately.";
  $("secretBannerBoundary").textContent =
    errObj.platform_boundary_note ||
    "Rust memory buffers were zeroized. Note: browser clipboard and JS heap cannot be physically wiped; use the air-gapped CLI for strict isolation.";
  $("secretBanner").classList.add("visible");
}

function hideSecretGuard() {
  $("secretBanner").classList.remove("visible");
}

function triggerDownload(filename, content, mimeType) {
  const blob = content instanceof Uint8Array
    ? new Blob([content], { type: mimeType })
    : new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function renderAddressTable(items, tierGated = false, extraWarnings = []) {
  let html = "";
  if (tierGated) {
    html += `<div class="notice">Free tier analyzed the first entry. Activate a $9.9 Lifetime Pro offline Ed25519 license key in Tab 4 to unlock unlimited batch and full CSV history auditing.</div>`;
  }
  for (const w of extraWarnings) {
    html += `<div class="notice">${esc(w)}</div>`;
  }
  if (!items.length) return html;

  html += `<table><thead><tr><th>Address / Script</th><th>Type</th><th>Risk Tier</th><th>Cryptographic Basis &amp; Boundary</th><th>Action</th></tr></thead><tbody>`;
  for (const r of items) {
    html += `<tr>
      <td class="mono">${esc(r.normalized)}</td>
      <td>${esc(r.address_type)}<div class="sub">history_verified=${r.history_verified}</div></td>
      <td><span class="badge ${badgeClass(r.risk_level)}">${esc(r.risk_level)}</span></td>
      <td>${esc(r.rationale)}<div class="sub">${esc(r.honest_boundary)}</div></td>
      <td>${esc(r.recommendation)}</td>
    </tr>`;
  }
  html += `</tbody></table>`;
  return html;
}

function renderCbomResults() {
  const bar = $("cbomExportBar");
  if (!cbomFindings.length) {
    bar.style.display = "none";
    $("cbomResults").innerHTML = "";
    return;
  }
  bar.style.display = "flex";
  const crit = cbomFindings.filter((f) => f.risk_level === "CRITICAL").length;
  const high = cbomFindings.filter((f) => f.risk_level === "HIGH").length;
  const trans = cbomFindings.filter((f) => f.risk_level === "TRANSITION_BUFFER" || f.risk_level === "CONDITIONAL").length;
  const ok = cbomFindings.filter((f) => f.risk_level === "PQC_READY").length;

  let html = `<div class="grid-4" style="margin-top:14px;">
    <div class="kpi"><div class="kpi-label">Critical (256-bit ECC / Broken)</div><div class="kpi-val" style="color:var(--crit);">${crit}</div></div>
    <div class="kpi"><div class="kpi-label">High (Classical / Runtime)</div><div class="kpi-val" style="color:var(--crit);">${high}</div></div>
    <div class="kpi"><div class="kpi-label">Transition Buffer (CNSA 1.0)</div><div class="kpi-val" style="color:var(--warn);">${trans}</div></div>
    <div class="kpi"><div class="kpi-label">PQC-Ready</div><div class="kpi-val" style="color:var(--brand);">${ok}</div></div>
  </div>`;
  html += `<table><thead><tr><th>Source</th><th>Subject / Line</th><th>Algorithm</th><th>NSA 2026-12-02 Tier</th><th>Migration Action</th></tr></thead><tbody>`;
  for (const f of cbomFindings) {
    const bits = f.key_bits ? ` (${f.key_bits}-bit)` : "";
    html += `<tr>
      <td class="mono">${esc(f.source)}</td>
      <td>${esc(f.subject)}</td>
      <td class="mono">${esc(f.algorithm)}${esc(bits)}</td>
      <td><span class="badge ${badgeClass(f.risk_level)}">${esc(f.risk_level)}</span><div class="sub">${esc(f.nsa_dec2_category)}</div></td>
      <td>${esc(f.recommendation)}</td>
    </tr>`;
  }
  html += `</tbody></table>`;
  $("cbomResults").innerHTML = html;
}

function updateLicenseUI() {
  const badge = $("licenseBadge");
  const statusBox = $("licenseStatusBox");
  if (activeLicenseInfo && activeLicenseInfo.valid) {
    const tierUpper = String(activeLicenseInfo.tier || "pro").toUpperCase();
    badge.textContent = `TIER: ${tierUpper}`;
    badge.classList.add("pill-brand");
    statusBox.innerHTML = `<div class="notice notice-ok"><strong>Offline Ed25519 Signature Verified</strong><div class="mono" style="margin-top:4px;">${esc(activeLicenseInfo.watermark_line)}</div></div>`;
  } else {
    badge.textContent = "TIER: FREE";
    badge.classList.remove("pill-brand");
    statusBox.innerHTML = `<div class="sub">Currently running Community Free Tier. Paste a signed <code>PQCG1...</code> license key above to unlock Pro/Studio offline.</div>`;
  }
}

async function handleCbomFiles(fileList) {
  hideSecretGuard();
  for (const file of fileList) {
    const name = file.name;
    const low = name.toLowerCase();
    if (low.endsWith(".pem") || low.endsWith(".crt") || low.endsWith(".cer") || low.endsWith(".der")) {
      const buf = new Uint8Array(await file.arrayBuffer());
      const res = await runtime.auditCertBytes(name, buf);
      if (!res.ok) {
        if (res.secret_guard) {
          showSecretGuard(res, null);
          return;
        }
        $("cbomResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      } else {
        cbomFindings.push(...res.data);
      }
    } else if (low.endsWith(".pub") || low === "authorized_keys") {
      const txt = await file.text();
      const res = await runtime.auditOpenSsh(name, txt);
      if (!res.ok) {
        if (res.secret_guard) {
          showSecretGuard(res, null);
          return;
        }
      } else {
        cbomFindings.push(...res.data);
      }
    } else {
      const txt = await file.text();
      const res = await runtime.auditConfig(name, txt);
      if (!res.ok) {
        if (res.secret_guard) {
          showSecretGuard(res, null);
          return;
        }
      } else {
        cbomFindings.push(...res.data);
      }
    }
  }
  renderCbomResults();
}

async function boot() {
  await runtime.init();
  $("runtimeBadge").textContent = runtime.isTauri
    ? `TAURI NATIVE RUST v${runtime.engineVersion} · AIR-GAPPED MODE`
    : `RUST/WASM IN-MEMORY v${runtime.engineVersion} · ZERO FETCH`;

  // Restore saved license if valid
  activeLicenseToken = await runtime.loadLicenseToken();
  if (activeLicenseToken) {
    $("licenseInput").value = activeLicenseToken;
    const res = await runtime.verifyLicense(activeLicenseToken);
    if (res.ok) activeLicenseInfo = res.data;
  }
  updateLicenseUI();

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Theme toggle
  $("themeToggleBtn").addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "light" : "dark");
    $("themeToggleBtn").textContent = isDark ? "Dark Mode" : "Paper Light";
  });

  // Tab 1: Address Audit
  $("runAddrBtn").addEventListener("click", async () => {
    hideSecretGuard();
    const raw = $("addrInput").value.trim();
    if (!raw) return;
    const res = await runtime.auditBatch(raw, activeLicenseToken);
    if (!res.ok) {
      if (res.secret_guard) showSecretGuard(res, $("addrInput"));
      else $("addrResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    lastAddresses = res.data.report.results;
    $("addrResults").innerHTML = renderAddressTable(lastAddresses, res.data.tier_gated);
  });

  $("sampleTaprootBtn").addEventListener("click", () => {
    $("addrInput").value = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
    $("runAddrBtn").click();
  });
  $("sampleSegwitBtn").addEventListener("click", () => {
    $("addrInput").value = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    $("runAddrBtn").click();
  });
  $("sampleSecretBtn").addEventListener("click", () => {
    $("addrInput").value =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    $("runAddrBtn").click();
  });

  // Tab 1: CSV History
  $("csvFileInput").addEventListener("change", async (e) => {
    hideSecretGuard();
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const res = await runtime.auditCsv(text, activeLicenseToken);
    if (!res.ok) {
      if (res.secret_guard) showSecretGuard(res, null);
      else $("csvResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    const sum = res.data.summary;
    lastAddresses = sum.addresses;
    $("csvResults").innerHTML =
      `<div class="sub" style="margin-top:8px;">Detected Format: <strong>${esc(sum.detected_format)}</strong> | Rows: ${sum.rows_parsed} | Unique Addresses: ${sum.unique_addresses} | Exposed/Reused: ${sum.exposed_reused_count + sum.exposed_spent_count}</div>` +
      renderAddressTable(sum.addresses, res.data.tier_gated, sum.warnings);
  });

  $("loadSampleCsvBtn").addEventListener("click", async () => {
    hideSecretGuard();
    const sampleCsv = [
      "Date (UTC),Label,Value,Balance,Fee,Txid,Address",
      "2025-01-01,Deposit,1.50,1.50,0,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      "2025-02-01,Spend,-0.50,1.00,0.0001,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      "2025-03-01,Cold P2WSH,2.00,2.00,0,cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    ].join("\n");
    const res = await runtime.auditCsv(sampleCsv, activeLicenseToken);
    if (res.ok) {
      const sum = res.data.summary;
      lastAddresses = sum.addresses;
      $("csvResults").innerHTML =
        `<div class="sub" style="margin-top:8px;">Sample Sparrow CSV | Reused Exposed: ${sum.exposed_reused_count} | Unspent Protected: ${sum.unspent_hash_protected_count}</div>` +
        renderAddressTable(sum.addresses, res.data.tier_gated, sum.warnings);
    }
  });

  // Tab 2: Watch-Only Derivation
  $("sampleZpubBtn").addEventListener("click", () => {
    $("xpubInput").value =
      "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    $("deriveBtn").click();
  });

  $("deriveBtn").addEventListener("click", async () => {
    hideSecretGuard();
    const xpub = $("xpubInput").value.trim();
    if (!xpub) return;
    const recv = Number($("recvCountInput").value || 5);
    const chg = Number($("chgCountInput").value || 2);
    const res = await runtime.deriveWatchOnly(xpub, recv, chg, activeLicenseToken);
    if (!res.ok) {
      if (res.secret_guard) showSecretGuard(res, $("xpubInput"));
      else $("deriveResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    const rep = res.data.report;
    let html = "";
    if (res.data.tier_gated) {
      html += `<div class="notice">Free tier capped derivation at 5 receive + 2 change addresses. Activate Pro ($9.9) for up to 10,000 per chain.</div>`;
    }
    html += `<div class="sub" style="margin-top:8px;">Template: <strong>${esc(rep.descriptor.template)}</strong> | Network: ${esc(rep.descriptor.network)} | Statically Exposed: ${rep.statically_exposed_count}</div>`;
    html += `<table><thead><tr><th>Path</th><th>Address</th><th>Static Risk</th></tr></thead><tbody>`;
    for (const e of rep.entries) {
      html += `<tr><td class="mono">${esc(e.derivation_path)}</td><td class="mono">${esc(e.address)}</td><td><span class="badge ${badgeClass(e.risk_level)}">${esc(e.risk_level)}</span></td></tr>`;
    }
    html += `</tbody></table>`;
    $("deriveResults").innerHTML = html;
  });

  // Tab 2: Offline PSBT Builder
  $("samplePsbtBtn").addEventListener("click", () => {
    const sample = [
      {
        txid: "df47e0d08a400a23978a116a9d63f1e9c2105677f2685b357db6a54fd54c9031",
        vout: 0,
        amount_sats: 100000,
        address: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        is_reused_address: false,
      },
    ];
    $("utxoJsonInput").value = JSON.stringify(sample, null, 2);
    $("psbtDestInput").value = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    $("psbtAllowWitnessOnly").checked = true;
  });

  $("buildPsbtBtn").addEventListener("click", async () => {
    hideSecretGuard();
    let utxos;
    try {
      utxos = JSON.parse($("utxoJsonInput").value.trim());
    } catch {
      $("psbtResults").innerHTML = `<div class="notice">UTXO input must be a valid JSON array.</div>`;
      return;
    }
    const req = {
      utxos,
      destination_address: $("psbtDestInput").value.trim(),
      fee_rate_sat_vb: Number($("psbtFeeInput").value || 10),
      exposed_only: $("psbtExposedOnly").checked,
      allow_witness_only: $("psbtAllowWitnessOnly").checked,
    };
    const res = await runtime.buildPsbt(req, activeLicenseToken);
    if (!res.ok) {
      if (res.secret_guard) showSecretGuard(res, $("utxoJsonInput"));
      else $("psbtResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    const out = res.data;
    const warningsHtml = out.warnings.map((w) => `<div class="notice">${esc(w)}</div>`).join("");
    $("psbtResults").innerHTML = `
      ${warningsHtml}
      <div class="notice notice-ok">
        <strong>Unsigned BIP-174 PSBT Ready</strong> — Selected ${out.selected_inputs} input(s) | Total: ${out.total_input_sats} sats | Fee: ${out.fee_sats} sats (${out.estimated_vbytes} vB) | Output: ${out.output_sats} sats &rarr; <span class="mono">${esc(out.destination_address)}</span>
      </div>
      <pre class="codebox">${esc(out.psbt_base64)}</pre>
      <div class="row">
        <button type="button" class="btn" id="downloadPsbtBinBtn">Download .psbt Binary</button>
        <button type="button" class="btn btn-secondary btn-small" id="copyPsbtB64Btn">Copy Base64</button>
      </div>
      <div class="sub" style="margin-top:8px;">${esc(out.security_notice)}</div>
    `;
    $("downloadPsbtBinBtn").addEventListener("click", () => {
      triggerDownload("pqcguard-migration.psbt", hexToBytes(out.psbt_hex), "application/octet-stream");
    });
    $("copyPsbtB64Btn").addEventListener("click", () => {
      navigator.clipboard?.writeText(out.psbt_base64);
    });
  });

  // Tab 3: CBOM File Input & Drag/Drop
  $("cbomFileInput").addEventListener("change", (e) => {
    if (e.target.files?.length) handleCbomFiles(e.target.files);
  });
  $("samplePairingBtn")?.addEventListener("click", async () => {
    hideSecretGuard();
    const sampleSol = `pragma solidity ^0.8.20;\ncontract Groth16Verifier {\n  function verify() external view returns (bool ok) {\n    assembly { ok := staticcall(gas(), 0x08, 0, 0x180, 0, 0x20) }\n  }\n}\n`;
    const sampleCargo = `[dependencies]\nark-bn254 = "0.5"\nark-bls12-381 = "0.5"\nblst = "0.3"\nleanxmss = "0.1"\n`;
    const r1 = await runtime.auditConfig("Groth16Verifier.sol", sampleSol);
    const r2 = await runtime.auditConfig("Cargo.toml", sampleCargo);
    if (r1.ok) cbomFindings.push(...r1.data);
    if (r2.ok) cbomFindings.push(...r2.data);
    renderCbomResults();
  });
  const dz = $("cbomDropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) handleCbomFiles(e.dataTransfer.files);
  });

  $("copyOpensslBtn").addEventListener("click", () => {
    navigator.clipboard?.writeText($("opensslCmdText").textContent);
    $("copyOpensslBtn").textContent = "Copied";
    setTimeout(() => ($("copyOpensslBtn").textContent = "Copy Command"), 1500);
  });

  $("parseTlsBtn").addEventListener("click", async () => {
    hideSecretGuard();
    const txt = $("tlsTextInput").value.trim();
    if (!txt) return;
    const res = await runtime.auditTlsTranscript("openssl-s_client", txt);
    if (!res.ok) {
      if (res.secret_guard) showSecretGuard(res, $("tlsTextInput"));
      else $("cbomResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    cbomFindings.push(...res.data);
    renderCbomResults();
  });

  $("sampleTlsPqcBtn").addEventListener("click", () => {
    $("tlsTextInput").value =
      "SSL-Session:\n    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519MLKEM768, 1216 bits";
    $("parseTlsBtn").click();
  });
  $("sampleTlsGtsR4Btn").addEventListener("click", () => {
    $("tlsTextInput").value =
      "Certificate chain\n 0 s:CN = app.example.com\n   i:C = US, O = Google Trust Services, CN = WE1\n 1 s:C = US, O = Google Trust Services, CN = WE1\n   i:C = US, O = Google Trust Services LLC, CN = GTS Root R4\nSSL-Session:\n    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519MLKEM768, 1216 bits";
    $("parseTlsBtn").click();
  });
  $("sampleTlsLegacyBtn").addEventListener("click", () => {
    $("tlsTextInput").value =
      "SSL-Session:\n    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519, 253 bits";
    $("parseTlsBtn").click();
  });

  // Desktop native directory scan + explicit online TLS probe
  $("desktopScanDirBtn")?.addEventListener("click", async () => {
    const dirPath = $("desktopDirInput").value.trim();
    if (!dirPath) return;
    const res = await runtime.scanLocalDirectory(dirPath, activeLicenseToken);
    if (!res.ok) {
      $("cbomResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    cbomFindings.push(...res.data.findings);
    renderCbomResults();
  });

  $("enableOnlineProbe")?.addEventListener("change", (e) => {
    const enabled = e.target.checked;
    $("onlineProbeTarget").disabled = !enabled;
    $("runOnlineProbeBtn").disabled = !enabled;
  });

  $("runOnlineProbeBtn")?.addEventListener("click", async () => {
    const target = $("onlineProbeTarget").value.trim();
    if (!target) return;
    const res = await runtime.onlineTlsProbe(target);
    if (!res.ok) {
      $("cbomResults").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    cbomFindings.push(...res.data.findings);
    renderCbomResults();
  });

  // CBOM Exports
  $("exportCdxBtn").addEventListener("click", async () => {
    const json = await runtime.exportCycloneDx("local-audit", cbomFindings, new Date().toISOString());
    triggerDownload("pqcguard-cbom-1.7.cdx.json", json, "application/json");
  });
  $("exportSarifBtn").addEventListener("click", async () => {
    const json = await runtime.exportSarif(cbomFindings);
    triggerDownload("pqcguard-cbom.sarif.json", json, "application/sarif+json");
  });
  $("exportHtmlBtn").addEventListener("click", async () => {
    const html = await runtime.renderHtmlReport({
      addresses: lastAddresses,
      findings: cbomFindings,
      title: "PQCGuard Local — Offline Post-Quantum Audit Report",
      timestampUtc: new Date().toISOString(),
      auditorOrg: $("studioOrgInput").value.trim(),
      licenseToken: activeLicenseToken,
    });
    triggerDownload("pqcguard-audit-report.html", html, "text/html");
  });
  $("clearCbomBtn").addEventListener("click", () => {
    cbomFindings = [];
    renderCbomResults();
  });

  // Tab 4: License Activation
  $("activateLicenseBtn").addEventListener("click", async () => {
    hideSecretGuard();
    const token = $("licenseInput").value.trim();
    if (!token) return;
    const res = await runtime.verifyLicense(token);
    if (!res.ok) {
      $("licenseStatusBox").innerHTML = `<div class="notice">${esc(res.error)}</div>`;
      return;
    }
    activeLicenseToken = token;
    activeLicenseInfo = res.data;
    await runtime.saveLicenseToken(token);
    updateLicenseUI();
  });

  $("clearLicenseBtn").addEventListener("click", async () => {
    activeLicenseToken = "";
    activeLicenseInfo = null;
    $("licenseInput").value = "";
    await runtime.saveLicenseToken("");
    updateLicenseUI();
  });
}

boot().catch((err) => {
  $("runtimeBadge").textContent = `INIT ERROR: ${err?.message || err}`;
});
