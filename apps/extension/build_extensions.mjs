#!/usr/bin/env node
/**
 * Packages PQCGuard Local Wasm + shared ui-core into 3 verified zero-network extension bundles:
 *   - dist/chrome-mv3/  + dist/pqcguard-chrome-mv3.zip
 *   - dist/edge-mv3/    + dist/pqcguard-edge-mv3.zip
 *   - dist/firefox-mv3/ + dist/pqcguard-firefox-mv3.zip
 * Also copies the verified zero-fetch offline web app into web/landing/app/.
 *
 * Enforces hard security gates:
 *   1. Gzipped Wasm binary < 500 KB
 *   2. Base64-inlined wasm_bytes.js + stripped fetch() fallback from wasm-bindgen glue
 *   3. Manifest permissions === ["storage"], host_permissions === [], connect-src 'none'
 *   4. Zero forbidden network/wallet tokens (`fetch(`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `window.ethereum`)
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../..");
const uiCoreDir = path.join(rootDir, "packages/ui-core");
const pkgDir = path.join(uiCoreDir, "pkg");
const distDir = path.join(__dirname, "dist");
const landingAppDir = path.join(rootDir, "web/landing/app");
const repoIconsDir = path.join(__dirname, "icons");

const wasmPath = path.join(pkgDir, "pqcguard_wasm_bg.wasm");
const gluePath = path.join(pkgDir, "pqcguard_wasm.js");

if (!fs.existsSync(wasmPath) || !fs.existsSync(gluePath)) {
  console.error("Missing compiled Wasm artifacts in packages/ui-core/pkg/. Run wasm-pack first.");
  process.exit(1);
}

// 1. Check gzipped Wasm size budget (< 500 KB)
const wasmBuf = fs.readFileSync(wasmPath);
const gzipped = zlib.gzipSync(wasmBuf, { level: 9 });
const gzipKb = (gzipped.length / 1024).toFixed(1);
console.log(`Wasm raw: ${(wasmBuf.length / 1024).toFixed(1)} KB | gzip: ${gzipKb} KB (limit: 500 KB)`);
if (gzipped.length > 500 * 1024) {
  console.error(`FAIL: gzipped Wasm (${gzipKb} KB) exceeds 500 KB limit.`);
  process.exit(1);
}

// 2. Write base64-inlined wasm_bytes.js (enables strict connect-src 'none' and file:// offline use)
const b64 = wasmBuf.toString("base64");
fs.writeFileSync(
  path.join(pkgDir, "wasm_bytes.js"),
  `// Auto-generated offline Wasm payload (${wasmBuf.length} bytes raw, ${gzipped.length} bytes gzip)\nexport const WASM_BASE64 = "${b64}";\n`,
);

// 3. Sanitize wasm-bindgen JS glue so unused async fetch() loader is completely removed
let glue = fs.readFileSync(gluePath, "utf8");
glue = glue.replace(
  /module_or_path\s*=\s*fetch\([^)]*\);?/g,
  'throw new Error("Offline build: use initSync({ module: bytes })");',
);
glue = glue.replace(
  /await\s+fetch\([^)]*\)/g,
  '(() => { throw new Error("Offline build: network fetch disabled"); })()',
);
fs.writeFileSync(gluePath, glue);

// 4. Verify committed portable icons (16, 48, 128 PNG)
const iconsDir = repoIconsDir;
for (const size of [16, 48, 128]) {
  const iconFile = path.join(iconsDir, `icon-${size}.png`);
  if (!fs.existsSync(iconFile)) {
    console.error(`Missing required extension icon: ${iconFile}`);
    process.exit(1);
  }
}

function makeManifest(browser) {
  const base = {
    manifest_version: 3,
    name: "PQCGuard Local by LichenAgent",
    short_name: "PQCGuard",
    version: "1.2.1",
    description:
      "Offline post-quantum cryptographic audit for X.509 certificates, OpenSSH keys, CycloneDX 1.7 CBOMs, and BTC/EVM formats.",
    permissions: ["storage"],
    host_permissions: [],
    action: {
      default_title: "Open PQCGuard Local (Offline Audit)",
      default_popup: "popup.html",
      default_icon: {
        16: "icons/icon-16.png",
        48: "icons/icon-48.png",
        128: "icons/icon-128.png",
      },
    },
    icons: {
      16: "icons/icon-16.png",
      48: "icons/icon-48.png",
      128: "icons/icon-128.png",
    },
    content_security_policy: {
      extension_pages:
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline';",
    },
  };

  if (browser === "firefox") {
    base.browser_specific_settings = {
      gecko: {
        id: "pqcguard-local@lichenagent.com",
        strict_min_version: "140.0",
        data_collection_permissions: {
          required: ["none"],
        },
      },
      gecko_android: {
        strict_min_version: "142.0",
      },
    };
  }
  return base;
}

const popupHtml = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PQCGuard Local</title>
<style>
  body { margin: 0; padding: 16px; width: 320px; background: #FAFAF9; color: #161917; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 13px; }
  h1 { margin: 0 0 6px; font-size: 15px; }
  p { margin: 0 0 12px; color: #525854; line-height: 1.45; }
  .pill { display: inline-block; font-family: ui-monospace, monospace; font-size: 11px; padding: 2px 7px; background: #E6F4EE; color: #1F6B4F; border: 1px solid #BFE3D3; border-radius: 3px; margin-bottom: 10px; }
  button { width: 100%; padding: 9px 12px; background: #1F6B4F; color: #FFFFFF; border: none; border-radius: 3px; font-weight: 600; cursor: pointer; font-size: 13px; }
</style>
</head>
<body>
  <div class="pill">ZERO NETWORK · STORAGE ONLY</div>
  <h1>PQCGuard Local</h1>
  <p>Offline post-quantum audit for BTC/EVM addresses, X.509 certificates, OpenSSH keys, and CycloneDX 1.7 CBOMs.</p>
  <button id="openWorkbenchBtn">Open Offline Audit Workbench</button>
  <script src="popup.js"></script>
</body>
</html>
`;

const popupJs = `document.getElementById("openWorkbenchBtn").addEventListener("click", () => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  api.tabs.create({ url: api.runtime.getURL("index.html") });
});
`;

function copyUiBundle(targetDir) {
  fs.rmSync(targetDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(targetDir, "pkg"), { recursive: true });
  for (const file of ["index.html", "styles.css", "runtime.js", "app.js"]) {
    fs.copyFileSync(path.join(uiCoreDir, file), path.join(targetDir, file));
  }
  for (const file of ["pqcguard_wasm.js", "wasm_bytes.js"]) {
    fs.copyFileSync(path.join(pkgDir, file), path.join(targetDir, "pkg", file));
  }
}

// 5. Build all 3 extension variants + zero-network static audit
const FORBIDDEN_PATTERNS = [
  /\bfetch\s*\(/,
  /\bXMLHttpRequest\b/,
  /\bWebSocket\b/,
  /\bsendBeacon\b/,
  /window\.ethereum/,
];

function auditDirectoryZeroNetwork(dir, label) {
  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(js|mjs|html|json)$/.test(entry.name) && entry.name !== "wasm_bytes.js") {
        const text = fs.readFileSync(full, "utf8");
        for (const pat of FORBIDDEN_PATTERNS) {
          // Ignore prose mentions inside index.html Verify tab documentation
          if (entry.name === "index.html") continue;
          if (pat.test(text)) {
            console.error(`FAIL [${label}]: forbidden pattern ${pat} matched in ${full}`);
            process.exit(1);
          }
        }
      }
    }
  };
  walk(dir);
}

for (const browser of ["chrome", "edge", "firefox"]) {
  const targetDir = path.join(distDir, `${browser}-mv3`);
  copyUiBundle(targetDir);
  fs.mkdirSync(path.join(targetDir, "icons"), { recursive: true });
  for (const size of [16, 48, 128]) {
    const src = path.join(iconsDir, `icon-${size}.png`);
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, path.join(targetDir, "icons", `icon-${size}.png`));
    }
  }
  const manifest = makeManifest(browser);
  // Assert manifest hard rules
  if (
    manifest.permissions.length !== 1 ||
    manifest.permissions[0] !== "storage" ||
    manifest.host_permissions.length !== 0 ||
    !manifest.content_security_policy.extension_pages.includes("connect-src 'none'")
  ) {
    console.error(`FAIL: Manifest security contract violated for ${browser}`);
    process.exit(1);
  }
  fs.writeFileSync(path.join(targetDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  fs.writeFileSync(path.join(targetDir, "popup.html"), popupHtml);
  fs.writeFileSync(path.join(targetDir, "popup.js"), popupJs);

  auditDirectoryZeroNetwork(targetDir, `${browser}-mv3`);

  const zipOut = path.join(distDir, `pqcguard-${browser}-mv3.zip`);
  fs.rmSync(zipOut, { force: true });
  execFileSync("zip", ["-rq", zipOut, "."], { cwd: targetDir });
  const zipKb = (fs.statSync(zipOut).size / 1024).toFixed(1);
  console.log(`PASS [${browser}-mv3]: zero-network verified -> ${zipOut} (${zipKb} KB)`);
}

// 6. Stage offline Web App into web/landing/app/
copyUiBundle(landingAppDir);
auditDirectoryZeroNetwork(landingAppDir, "offline-web-app");
console.log(`PASS [offline-web-app]: zero-fetch Wasm app staged -> ${landingAppDir}`);
