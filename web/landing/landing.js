document.getElementById("langToggle").addEventListener("click", () => {
  const html = document.documentElement;
  const next = html.getAttribute("data-lang") === "en" ? "cn" : "en";
  html.setAttribute("data-lang", next);
});

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.pane).classList.add("active");
  });
});

(function showPurchaseBanner() {
  const params = new URLSearchParams(window.location.search);
  const tier = params.get("purchase");
  if (tier === "pro" || tier === "studio") {
    const banner = document.getElementById("purchaseBanner");
    if (banner) banner.style.display = "block";
  }
})();

(function wirePqcguardOrderIntake() {
  const TIERS = {
    pro_990: "PQCGuard Lifetime Pro ($9.9 one-time · 1 seat offline PQCG1 key)",
    studio_2990: "PQCGuard Studio / Audit Team ($29.9 one-time · 5 offline seats + CI)",
    audit_490: "72-Hour BN254 / ZK & Wallet PQC Audit ($490 fixed · signed CycloneDX 1.7 + roadmap + Studio 5-seat)",
    protocol_1490: "Protocol-Wide PQC Readiness & PR Pack ($1,490 fixed · up to 10 repos + CI gates + board dossier)",
  };
  const tierEl = document.getElementById("pqcg-tier");
  const payEl = document.getElementById("pqcg-pay");
  const targetEl = document.getElementById("pqcg-target");
  const emailEl = document.getElementById("pqcg-email");
  const previewEl = document.getElementById("pqcg-order-preview");
  const mailtoEl = document.getElementById("pqcg-mailto-btn");
  const copyBtn = document.getElementById("pqcg-copy-btn");
  const statusEl = document.getElementById("pqcg-copy-status");
  if (!tierEl || !previewEl || !mailtoEl) return;

  function refresh() {
    const tier = TIERS[tierEl.value] || TIERS.audit_490;
    const pay = payEl ? payEl.value : "US ACH / Fedwire Corporate Invoice (USD)";
    const target = (targetEl?.value || "").trim() || "(add public repo URL or organization)";
    const email = (emailEl?.value || "").trim() || "(add email for invoice / PQCG1 key)";
    const body = [
      "PQCGuard Local Commercial Invoice / Order Request",
      `Package: ${tier}`,
      `Settlement: ${pay}`,
      `Target Repo / Org: ${target}`,
      `Billing / Delivery Email: ${email}`,
      "Source: https://lichenagent.com/pqcguard/#order-intake",
    ].join("\n");
    previewEl.value = body;
    mailtoEl.href = `mailto:kris@lichenagent.com?subject=${encodeURIComponent("[PQCGuard Order] " + tier)}&body=${encodeURIComponent(body)}`;
  }

  [tierEl, payEl, targetEl, emailEl].forEach((el) => {
    if (!el) return;
    el.addEventListener("input", refresh);
    el.addEventListener("change", refresh);
  });

  document.querySelectorAll(".pqcg-pick-tier").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.tier && TIERS[b.dataset.tier]) {
        tierEl.value = b.dataset.tier;
        refresh();
      }
      document.getElementById("order-intake")?.scrollIntoView({ behavior: "smooth", block: "center" });
      targetEl?.focus();
    });
  });

  copyBtn?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(previewEl.value);
      if (statusEl) statusEl.textContent = "Copied — send to kris@lichenagent.com for a 2-hour invoice & SOW response.";
    } catch {
      previewEl.select();
      document.execCommand("copy");
      if (statusEl) statusEl.textContent = "Copied to clipboard.";
    }
  });

  const params = new URLSearchParams(window.location.search);
  const preTier = params.get("tier");
  const preRepo = params.get("repo");
  if (preTier && TIERS[preTier]) tierEl.value = preTier;
  if (preRepo && targetEl) targetEl.value = preRepo;
  refresh();
})();
