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
