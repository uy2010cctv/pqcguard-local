/**
 * Dual-Runtime Bridge for PQCGuard Local:
 * - Tauri v2 Desktop: calls native Rust IPC commands directly (zero Wasm overhead + native FS/TLS probe)
 * - Browser / Chrome / Edge / Firefox MV3 Extensions / file:// Offline HTML:
 *   loads base64-inlined Wasm bytes via `initSync` — ZERO network requests, 100% compatible with `connect-src 'none'`.
 */

const STORAGE_KEY = "pqcguard_license_token_v1";
let wasmMod = null;

function base64ToBytes(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export class PqcRuntime {
  constructor() {
    this.isTauri = typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
    this.ready = false;
    this.engineVersion = "1.2.1";
  }

  async init() {
    if (this.ready) return;
    if (this.isTauri) {
      document.body.classList.add("is-desktop");
      this.engineVersion = await this.tauriInvoke("engine_version", {});
    } else {
      const [mod, bytesMod] = await Promise.all([
        import("./pkg/pqcguard_wasm.js"),
        import("./pkg/wasm_bytes.js"),
      ]);
      wasmMod = mod;
      const wasmBytes = base64ToBytes(bytesMod.WASM_BASE64);
      wasmMod.initSync({ module: wasmBytes });
      this.engineVersion = wasmMod.engine_version();
    }
    this.ready = true;
  }

  async tauriInvoke(cmd, args) {
    return window.__TAURI_INTERNALS__.invoke(cmd, args);
  }

  async loadLicenseToken() {
    if (this.isTauri) {
      return (await this.tauriInvoke("load_saved_license_token", {})) || "";
    }
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      return new Promise((resolve) => {
        chrome.storage.local.get([STORAGE_KEY], (res) => resolve(res[STORAGE_KEY] || ""));
      });
    }
    try {
      return localStorage.getItem(STORAGE_KEY) || "";
    } catch {
      return "";
    }
  }

  async saveLicenseToken(token) {
    if (this.isTauri) {
      return this.tauriInvoke("save_license_token", { token });
    }
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      return new Promise((resolve) => {
        chrome.storage.local.set({ [STORAGE_KEY]: token }, () => resolve());
      });
    }
    try {
      localStorage.setItem(STORAGE_KEY, token);
    } catch {
      // Ignore storage errors in sandboxed iframes
    }
  }

  async verifyLicense(token) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("verify_license_cmd", { token }));
    }
    return JSON.parse(wasmMod.verify_license_json(token));
  }

  async checkSecrets(input, allowTxidHex = false) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("check_secrets_cmd", { input, allowTxidHex }));
    }
    return JSON.parse(wasmMod.check_secrets_json(input, allowTxidHex));
  }

  async auditBatch(rawBatch, licenseToken) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("audit_batch_cmd", { rawBatch, licenseToken }));
    }
    return JSON.parse(wasmMod.audit_batch_json(rawBatch, licenseToken || undefined));
  }

  async auditCsv(csvText, licenseToken) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("audit_csv_cmd", { csvText, licenseToken }));
    }
    return JSON.parse(wasmMod.audit_csv_json(csvText, licenseToken || undefined));
  }

  async auditCertBytes(source, uint8Bytes) {
    if (this.isTauri) {
      return JSON.parse(
        await this.tauriInvoke("audit_cert_bytes_cmd", {
          source,
          bytes: Array.from(uint8Bytes),
        }),
      );
    }
    return JSON.parse(wasmMod.audit_cert_bytes_json(source, uint8Bytes));
  }

  async auditOpenSsh(source, content) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("audit_openssh_cmd", { source, content }));
    }
    return JSON.parse(wasmMod.audit_openssh_json(source, content));
  }

  async auditConfig(source, content) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("audit_config_cmd", { source, content }));
    }
    return JSON.parse(wasmMod.audit_config_json(source, content));
  }

  async auditTlsTranscript(source, transcript) {
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("audit_tls_transcript_cmd", { source, transcript }));
    }
    return JSON.parse(wasmMod.audit_tls_transcript_json(source, transcript));
  }

  async deriveWatchOnly(descriptorOrXpub, receiveCount, changeCount, licenseToken) {
    if (this.isTauri) {
      return JSON.parse(
        await this.tauriInvoke("derive_watch_only_cmd", {
          descriptorOrXpub,
          receiveCount,
          changeCount,
          licenseToken,
        }),
      );
    }
    return JSON.parse(
      wasmMod.derive_watch_only_json(descriptorOrXpub, receiveCount, changeCount, licenseToken || undefined),
    );
  }

  async buildPsbt(requestObj, licenseToken) {
    const requestJson = JSON.stringify(requestObj);
    if (this.isTauri) {
      return JSON.parse(await this.tauriInvoke("build_psbt_cmd", { requestJson, licenseToken }));
    }
    return JSON.parse(wasmMod.build_psbt_json(requestJson, licenseToken || undefined));
  }

  async scanLocalDirectory(dirPath, licenseToken) {
    if (!this.isTauri) {
      return { ok: false, error: "Recursive directory scanning requires the Desktop App or CLI." };
    }
    return JSON.parse(await this.tauriInvoke("scan_directory_cmd", { dirPath, licenseToken }));
  }

  async onlineTlsProbe(target) {
    if (!this.isTauri) {
      return { ok: false, error: "Live TLS probe is disabled in browser extensions; use the offline openssl command instead." };
    }
    return JSON.parse(await this.tauriInvoke("online_tls_probe_cmd", { target }));
  }

  async exportCycloneDx(targetLabel, findings, timestampUtc) {
    const findingsJson = JSON.stringify(findings);
    if (this.isTauri) {
      return this.tauriInvoke("export_cyclonedx_cmd", { targetLabel, findingsJson, timestampUtc });
    }
    return wasmMod.export_cyclonedx_json(targetLabel, findingsJson, timestampUtc);
  }

  async exportSarif(findings) {
    const findingsJson = JSON.stringify(findings);
    if (this.isTauri) {
      return this.tauriInvoke("export_sarif_cmd", { findingsJson });
    }
    return wasmMod.export_sarif_json(findingsJson);
  }

  async renderHtmlReport({ addresses, findings, title, timestampUtc, auditorOrg, licenseToken }) {
    const addressesJson = JSON.stringify(addresses);
    const findingsJson = JSON.stringify(findings);
    if (this.isTauri) {
      return this.tauriInvoke("render_html_report_cmd", {
        addressesJson,
        findingsJson,
        title,
        timestampUtc,
        auditorOrg: auditorOrg || null,
        licenseToken: licenseToken || null,
      });
    }
    return wasmMod.render_html_report_str(
      addressesJson,
      findingsJson,
      title,
      timestampUtc,
      auditorOrg || undefined,
      licenseToken || undefined,
    );
  }
}
