use crate::license::VerifiedLicense;
use crate::types::{AddressAuditResult, CryptoFinding, RiskLevel};

const LICHENAGENT_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="28" height="28" fill="none" aria-hidden="true"><path d="M18 14L48 8L54 22L24 28L18 14Z" fill="#8BBBA5"/><path d="M13 28L46 21.5L52 35.5L19 42L13 28Z" fill="#1F6B4F"/><path d="M8 42L44 35L50 49L14 56L8 42Z" fill="#161917"/></svg>"##;

#[derive(Debug, Clone, Default)]
pub struct ReportOptions {
    pub title: String,
    pub generated_at_utc: String,
    pub auditor_org: Option<String>,
    pub license: Option<VerifiedLicense>,
}

/// Render a self-contained, zero-network, print-to-PDF ready HTML audit report
/// strictly styled in LichenAgent paper-white (#FAFAF9) + charcoal (#161917) + moss green (#1F6B4F), 0 emojis.
pub fn render_html_report(
    addresses: &[AddressAuditResult],
    crypto_findings: &[CryptoFinding],
    opts: &ReportOptions,
) -> String {
    let title = if opts.title.trim().is_empty() {
        "PQCGuard Local — Offline Post-Quantum Audit Report"
    } else {
        opts.title.trim()
    };
    let generated = if opts.generated_at_utc.trim().is_empty() {
        "Local Air-Gapped Session"
    } else {
        opts.generated_at_utc.trim()
    };

    let crit_total = addresses
        .iter()
        .filter(|a| a.risk_level == RiskLevel::Critical)
        .count()
        + crypto_findings
            .iter()
            .filter(|f| f.risk_level == RiskLevel::Critical)
            .count();
    let high_total = addresses
        .iter()
        .filter(|a| a.risk_level == RiskLevel::High)
        .count()
        + crypto_findings
            .iter()
            .filter(|f| f.risk_level == RiskLevel::High)
            .count();
    let transition_total = addresses
        .iter()
        .filter(|a| {
            matches!(
                a.risk_level,
                RiskLevel::TransitionBuffer
                    | RiskLevel::ModerateHashProtected
                    | RiskLevel::Conditional
                    | RiskLevel::HistoryRequired
            )
        })
        .count()
        + crypto_findings
            .iter()
            .filter(|f| {
                matches!(
                    f.risk_level,
                    RiskLevel::TransitionBuffer | RiskLevel::Conditional
                )
            })
            .count();
    let ready_total = addresses
        .iter()
        .filter(|a| {
            matches!(
                a.risk_level,
                RiskLevel::PqcReady | RiskLevel::LowLongExposure
            )
        })
        .count()
        + crypto_findings
            .iter()
            .filter(|f| f.risk_level == RiskLevel::PqcReady)
            .count();

    let header_org = opts
        .auditor_org
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| opts.license.as_ref().and_then(|l| l.org.as_deref()))
        .unwrap_or("LichenAgent");

    let watermark = opts
        .license
        .as_ref()
        .map(|l| l.watermark_line.clone())
        .unwrap_or_else(|| "Community Free Tier — Offline Self-Audit".into());

    let mut addr_rows = String::new();
    for a in addresses {
        addr_rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}<div class=\"sub\">{}</div></td><td>{}</td></tr>\n",
            escape_html(&a.normalized),
            escape_html(&a.address_type),
            a.risk_level.css_class(),
            escape_html(a.risk_level.as_badge()),
            escape_html(&a.rationale),
            escape_html(&a.honest_boundary),
            escape_html(&a.recommendation),
        ));
    }

    let mut crypto_rows = String::new();
    for f in crypto_findings {
        let bits = f
            .key_bits
            .map(|b| format!("{b}-bit"))
            .unwrap_or_else(|| "-".into());
        crypto_rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{} ({})</td><td><span class=\"badge {}\">{}</span><div class=\"sub\">{}</div></td><td>{}</td></tr>\n",
            escape_html(&f.source),
            escape_html(&f.subject),
            escape_html(&f.algorithm),
            escape_html(&bits),
            f.risk_level.css_class(),
            escape_html(f.risk_level.as_badge()),
            escape_html(&f.nsa_dec2_category),
            escape_html(&f.recommendation),
        ));
    }

    let addr_section = if addresses.is_empty() {
        String::new()
    } else {
        format!(
            r#"<section>
<h2>1. Self-Custody Address &amp; Script Audit ({})</h2>
<table>
<thead><tr><th>Address / Script</th><th>Type</th><th>Risk Tier</th><th>Cryptographic Basis &amp; Boundary</th><th>Action</th></tr></thead>
<tbody>
{}
</tbody>
</table>
</section>"#,
            addresses.len(),
            addr_rows
        )
    };

    let crypto_section = if crypto_findings.is_empty() {
        String::new()
    } else {
        format!(
            r#"<section>
<h2>2. Certificate, SSH &amp; CBOM Findings ({})</h2>
<table>
<thead><tr><th>Source</th><th>Subject / Directive</th><th>Algorithm</th><th>NSA 2026-12-02 Tier</th><th>Migration Action</th></tr></thead>
<tbody>
{}
</tbody>
</table>
</section>"#,
            crypto_findings.len(),
            crypto_rows
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>{title_esc}</title>
<style>
:root {{
  --bg: #FAFAF9;
  --card: #FFFFFF;
  --border: #E4E6E3;
  --ink: #161917;
  --muted: #525854;
  --brand: #1F6B4F;
  --warn: #B45309;
  --crit: #B91C1C;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 32px;
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
  font-size: 14px;
}}
.sheet {{
  max-width: 1080px;
  margin: 0 auto;
  background: var(--card);
  border: 1px solid var(--border);
  padding: 32px 36px;
}}
header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  border-bottom: 2px solid var(--ink);
  padding-bottom: 18px;
  margin-bottom: 24px;
  gap: 16px;
}}
.brand {{ display: flex; align-items: center; gap: 10px; }}
.brand-name {{ font-weight: 700; font-size: 16px; letter-spacing: -0.01em; }}
.meta {{ text-align: right; font-size: 12px; color: var(--muted); }}
h1 {{ margin: 8px 0 4px; font-size: 22px; letter-spacing: -0.02em; }}
h2 {{ margin: 28px 0 12px; font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
.summary {{
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin-bottom: 24px;
}}
.kpi {{
  border: 1px solid var(--border);
  background: var(--bg);
  padding: 14px 16px;
}}
.kpi-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
.kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
.kpi-crit {{ color: var(--crit); }}
.kpi-warn {{ color: var(--warn); }}
.kpi-ok {{ color: var(--brand); }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ border: 1px solid var(--border); padding: 10px 12px; text-align: left; vertical-align: top; }}
th {{ background: var(--bg); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; word-break: break-all; }}
.sub {{ margin-top: 6px; font-size: 12px; color: var(--muted); }}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border-radius: 3px;
  white-space: nowrap;
}}
.badge-crit {{ background: #FEE2E2; color: var(--crit); border: 1px solid #FECACA; }}
.badge-warn {{ background: #FEF3C7; color: var(--warn); border: 1px solid #FDE68A; }}
.badge-ok {{ background: #E6F4EE; color: var(--brand); border: 1px solid #BFE3D3; }}
footer {{
  margin-top: 32px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--muted);
  display: flex;
  justify-content: space-between;
  gap: 16px;
}}
@media print {{
  body {{ background: #FFFFFF; padding: 0; }}
  .sheet {{ border: none; padding: 0; }}
}}
</style>
</head>
<body>
<div class="sheet">
<header>
  <div>
    <div class="brand">{LICHENAGENT_LOGO_SVG}<span class="brand-name">{org_esc} &middot; PQCGuard Local v1.2</span></div>
    <h1>{title_esc}</h1>
    <div class="sub">100% Offline Cryptographic Audit &middot; Zero Network Transmission &middot; Policy Baseline: NSA/CISA 2026-12-02 + NIST FIPS 203/204/205</div>
  </div>
  <div class="meta">
    <div><strong>Generated:</strong> {gen_esc}</div>
    <div class="mono">{wm_esc}</div>
  </div>
</header>

<div class="summary">
  <div class="kpi"><div class="kpi-label">Critical (Priority 1)</div><div class="kpi-val kpi-crit">{crit_total}</div></div>
  <div class="kpi"><div class="kpi-label">High (Classical)</div><div class="kpi-val kpi-crit">{high_total}</div></div>
  <div class="kpi"><div class="kpi-label">Transition / Review</div><div class="kpi-val kpi-warn">{transition_total}</div></div>
  <div class="kpi"><div class="kpi-label">PQC-Ready / Hash-Protected</div><div class="kpi-val kpi-ok">{ready_total}</div></div>
</div>

{addr_section}
{crypto_section}

<footer>
  <div>Disclaimer: Static cryptographic inspection and unsigned migration planning only. Does not constitute financial or legal advice; verify every transaction on your hardware wallet before signing.</div>
  <div class="mono">lichenagent.com/pqcguard</div>
</footer>
</div>
</body>
</html>
"#,
        title_esc = escape_html(title),
        org_esc = escape_html(header_org),
        gen_esc = escape_html(generated),
        wm_esc = escape_html(&watermark),
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btc::audit_btc_static;

    #[test]
    fn html_report_renders_clean_lichenagent_theme_without_emojis() {
        let addr = audit_btc_static("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr").unwrap();
        let html = render_html_report(&[addr], &[], &ReportOptions::default());
        assert!(html.contains("#FAFAF9"));
        assert!(html.contains("#1F6B4F"));
        assert!(html.contains("CRITICAL"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains('🚀'));
        assert!(!html.contains('🔴'));
    }
}
