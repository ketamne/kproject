//! Geracao de Boletim de Seguranca em HTML autocontido com higienizacao de identidade (Ponto de Risco #7).
//!
//! Regras:
//! - Modulo 100% puro e livre de I/O.
//! - Embute o logotipo e favicon oficiais diretamente de `crate::branding` em base64 (sem recursos externos).
//! - Mascara caminhos com nome de usuario (`<USER>`), hostname (`<HOST>`) e SIDs (`<SID>`) antes de escapar HTML.

use crate::{
    branding,
    i18n::{self, Lang},
    network::RouteAssessment,
    snapshot::{Feature, KillSwitchView, StatusSnapshot, VpnView},
    Mode, Status,
};

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Codifica bytes em Base64 padrao (RFC 4648).
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(BASE64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Escapa caracteres especiais HTML para evitar injecao de markup.
pub fn html_escape(input: &str) -> String {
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

/// Mascara SIDs Windows (`S-1-...`), caminhos `\Users\<nome>` / `/Users/<nome>`,
/// nome de usuario opcional e hostname opcional para exportacao segura.
pub fn sanitize_report_text(
    input: &str,
    extra_user: Option<&str>,
    extra_host: Option<&str>,
) -> String {
    let step1 = mask_windows_sids(input);
    let step2 = mask_users_paths(&step1);
    let step3 = if let Some(user) = extra_user.map(str::trim).filter(|s| s.len() >= 2) {
        replace_token_case_insensitive(&step2, user, "<USER>")
    } else {
        step2
    };
    if let Some(host) = extra_host.map(str::trim).filter(|s| s.len() >= 2) {
        replace_token_case_insensitive(&step3, host, "<HOST>")
    } else {
        step3
    }
}

fn mask_windows_sids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'S' || bytes[i] == b's')
            && i + 4 <= bytes.len()
            && &bytes[i + 1..i + 4] == b"-1-"
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            let mut j = i + 4;
            let mut valid = false;
            let mut seg_digits = 0usize;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    seg_digits += 1;
                    j += 1;
                } else if b == b'-' && seg_digits > 0 {
                    valid = true;
                    seg_digits = 0;
                    j += 1;
                } else {
                    break;
                }
            }
            if seg_digits > 0 {
                valid = true;
            }
            if valid && (j == bytes.len() || !is_ident_char(bytes[j])) {
                out.push_str("<SID>");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn mask_users_paths(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest_lower = &lower[i..];
        let prefix_len = if rest_lower.starts_with("\\users\\") || rest_lower.starts_with("/users/")
        {
            Some(7)
        } else {
            None
        };
        if let Some(plen) = prefix_len {
            let after = i + plen;
            if after < input.len() {
                let rem = &input[after..];
                let user_end = rem
                    .find([
                        '\\', '/', ' ', '"', '\'', ';', ',', ')', ']', '\r', '\n', '\t',
                    ])
                    .unwrap_or(rem.len());
                if user_end > 0 {
                    out.push_str(&input[i..after]);
                    out.push_str("<USER>");
                    i = after + user_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_token_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    let haystack_lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if needle_lower.is_empty() || !haystack_lower.is_ascii() || !needle_lower.is_ascii() {
        // Fallback simples para strings nao-ASCII: substitui apenas correspondencia exata
        return input.replace(needle, replacement);
    }
    let hb = haystack_lower.as_bytes();
    let nb = needle_lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if i + nb.len() <= hb.len() && &hb[i..i + nb.len()] == nb {
            let left_ok = i == 0 || !is_ident_char(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_ident_char(hb[i + nb.len()]);
            if left_ok && right_ok {
                out.push_str(replacement);
                i += nb.len();
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Dados de entrada para renderizacao do Boletim de Seguranca em HTML.
pub struct ReportInput<'a> {
    pub lang: Lang,
    pub mode: Mode,
    pub snapshot: &'a StatusSnapshot,
    pub status: Option<&'a Status>,
    pub session_browser: &'a str,
    pub session_state: &'a str,
    pub generated_utc: &'a str,
    pub user_hint: Option<&'a str>,
    pub host_hint: Option<&'a str>,
}

fn sanitize_and_escape(input: &ReportInput<'_>, raw: &str) -> String {
    let sanitized = sanitize_report_text(raw, input.user_hint, input.host_hint);
    html_escape(&sanitized)
}

fn feature_badge(lang: Lang, feature: Feature) -> (&'static str, &'static str) {
    match feature {
        Feature::Verified => ("badge-ok", i18n::t(lang, "state_verified")),
        Feature::NotVerified => ("badge-warn", i18n::t(lang, "state_not_verified")),
        Feature::Failed => ("badge-fail", i18n::t(lang, "state_failed")),
        Feature::NotImplemented => ("badge-muted", i18n::t(lang, "state_not_implemented")),
    }
}

fn kill_switch_badge(lang: Lang, snap: &StatusSnapshot) -> (&'static str, &'static str) {
    if snap.panic_hold {
        return ("badge-fail", i18n::t(lang, "ks_panic"));
    }
    match snap.kill_switch {
        KillSwitchView::Armed => ("badge-ok", i18n::t(lang, "ks_armed")),
        KillSwitchView::Blocking => ("badge-fail", i18n::t(lang, "ks_blocking")),
        KillSwitchView::Inactive => ("badge-warn", i18n::t(lang, "ks_off")),
        KillSwitchView::Failed => ("badge-fail", i18n::t(lang, "ks_failed")),
    }
}

fn assessment_label(lang: Lang, assessment: RouteAssessment) -> &'static str {
    match assessment {
        RouteAssessment::VirtualEgress => i18n::t(lang, "route_virtual"),
        RouteAssessment::PhysicalEgress => i18n::t(lang, "route_physical"),
        RouteAssessment::MixedEgress => i18n::t(lang, "route_mixed"),
        RouteAssessment::Partial => i18n::t(lang, "route_partial"),
        RouteAssessment::Unknown => i18n::t(lang, "route_unknown"),
    }
}

/// Gera um documento HTML5 autocontido com o Boletim de Seguranca do Ketamin Project.
pub fn render_security_bulletin_html(input: &ReportInput<'_>) -> String {
    let lang = input.lang;
    let logo_b64 = encode_base64(branding::LOGO_64_PNG);
    let data_uri = format!("data:image/png;base64,{logo_b64}");

    let title = html_escape(i18n::t(lang, "report_html_title"));
    let subtitle = html_escape(i18n::t(lang, "report_html_subtitle"));
    let generated_lbl = html_escape(i18n::t(lang, "report_generated_label"));
    let mode_lbl = html_escape(i18n::t(lang, "report_mode_label"));
    let layers_heading = html_escape(i18n::t(lang, "report_section_layers"));
    let ks_heading = html_escape(i18n::t(lang, "report_section_killswitch"));
    let browsers_heading = html_escape(i18n::t(lang, "report_section_browsers"));
    let network_heading = html_escape(i18n::t(lang, "report_section_network"));
    let footer_note = html_escape(i18n::t(lang, "report_honesty_footer"));
    let sanitized_note = html_escape(i18n::t(lang, "report_sanitized_note"));

    let (vpn_cls, vpn_text) = match &input.snapshot.vpn {
        VpnView::Connected { name, .. } => (
            "badge-ok",
            format!(
                "{} ({})",
                i18n::t(lang, "vpn_connected"),
                sanitize_and_escape(input, name)
            ),
        ),
        VpnView::Disconnected => ("badge-warn", html_escape(i18n::t(lang, "vpn_disconnected"))),
        VpnView::NoRealProbe => (
            "badge-muted",
            html_escape(i18n::t(lang, "state_not_verified")),
        ),
    };

    let (ks_cls, ks_txt) = kill_switch_badge(lang, input.snapshot);
    let (tor_cls, tor_txt) = feature_badge(lang, input.snapshot.tor);
    let (ff_cls, ff_txt) = feature_badge(lang, input.snapshot.firefox);
    let (fp_cls, fp_txt) = feature_badge(lang, input.snapshot.fingerprint);
    let (tel_cls, tel_txt) = feature_badge(lang, input.snapshot.telemetria);
    let (tr_cls, tr_txt) = feature_badge(lang, input.snapshot.rastros);

    let mut network_html = String::new();
    if let Some(status) = input.status {
        let win = sanitize_and_escape(input, &status.host.windows);
        let assess = html_escape(assessment_label(lang, status.host.network.assessment));
        let ras = status
            .host
            .network
            .ras_active_connections
            .map_or_else(|| "-".to_string(), |c| c.to_string());

        network_html.push_str(&format!(
            "<div class=\"kv-grid\">\
                <div><span class=\"k\">Windows:</span> <span class=\"v\">{win}</span></div>\
                <div><span class=\"k\">{}</span> <span class=\"v\">{assess}</span></div>\
                <div><span class=\"k\">RAS:</span> <span class=\"v\">{ras}</span></div>\
            </div>",
            html_escape(i18n::t(lang, "report_route_assessment"))
        ));

        if !status.host.adapters.is_empty() {
            network_html.push_str("<table><thead><tr><th>#</th><th>Interface</th><th>LUID</th><th>Kind</th><th>State</th></tr></thead><tbody>");
            for a in &status.host.adapters {
                let aname = sanitize_and_escape(input, &a.name);
                let akind = html_escape(&format!("{:?}", a.kind));
                let astate = if a.up { "UP" } else { "DOWN" };
                network_html.push_str(&format!(
                    "<tr><td>{}</td><td>{aname}</td><td>{}</td><td>{akind}</td><td>{astate}</td></tr>",
                    a.index, a.luid
                ));
            }
            network_html.push_str("</tbody></table>");
        }

        if !status.host.network.routes.is_empty() {
            network_html.push_str("<table><thead><tr><th>Destination</th><th>LUID</th><th>Error</th></tr></thead><tbody>");
            for r in &status.host.network.routes {
                let dest = sanitize_and_escape(input, &r.destination);
                let luid = r
                    .interface_luid
                    .map_or_else(|| "-".to_string(), |v| v.to_string());
                let err = r.error.map_or_else(|| "-".to_string(), |e| format!("{e}"));
                network_html.push_str(&format!(
                    "<tr><td>{dest}</td><td>{luid}</td><td>{err}</td></tr>"
                ));
            }
            network_html.push_str("</tbody></table>");
        }
    } else {
        network_html.push_str(&format!(
            "<p class=\"muted\">{}</p>",
            html_escape(i18n::t(lang, "report_network_unavailable"))
        ));
    }

    let filters_count = input.snapshot.filters_in_model;

    format!(
        r#"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<link rel="icon" type="image/png" href="{data_uri}">
<style>
  :root {{
    --bg: #18181C;
    --panel: #202026;
    --border: #33333D;
    --pink: #FF2D78;
    --text: #FFFFFF;
    --muted: #A0A0A0;
    --ok: #22C55E;
    --warn: #EAB308;
    --fail: #EF4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 14px;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{
    display: flex;
    align-items: center;
    gap: 16px;
    border: 1px solid var(--pink);
    background: var(--panel);
    padding: 16px 20px;
    border-radius: 6px;
    margin-bottom: 16px;
  }}
  header img {{ width: 52px; height: 52px; border-radius: 4px; }}
  h1 {{ margin: 0; font-size: 20px; color: var(--pink); }}
  .sub {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 16px; margin-top: 8px; font-size: 12px; color: var(--muted); }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px 20px;
    margin-bottom: 16px;
  }}
  .card h2 {{
    margin: 0 0 12px 0;
    font-size: 15px;
    color: var(--pink);
    border-bottom: 1px solid var(--border);
    padding-bottom: 6px;
  }}
  .layers {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }}
  .layer {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 10px;
    background: #141418;
    border: 1px solid var(--border);
    border-radius: 4px;
  }}
  .badge {{
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 700;
  }}
  .badge-ok {{ background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid var(--ok); }}
  .badge-warn {{ background: rgba(234,179,8,0.16); color: var(--warn); border: 1px solid var(--warn); }}
  .badge-fail {{ background: rgba(239,68,68,0.16); color: var(--fail); border: 1px solid var(--fail); }}
  .badge-muted {{ background: rgba(160,160,160,0.12); color: var(--muted); border: 1px solid var(--border); }}
  .kv-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; margin-bottom: 12px; }}
  .k {{ color: var(--muted); }}
  .v {{ color: var(--text); font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--pink); }}
  .muted {{ color: var(--muted); }}
  footer {{ font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <img src="{data_uri}" alt="Ketamin Project">
    <div>
      <h1>{title}</h1>
      <div class="sub">{subtitle}</div>
      <div class="meta">
        <span>{generated_lbl} {generated_utc}</span>
        <span>{mode_lbl} {mode_label}</span>
        <span>v0.4.0-dev</span>
      </div>
    </div>
  </header>

  <section class="card">
    <h2>{layers_heading}</h2>
    <div class="layers">
      <div class="layer"><span>VPN</span><span class="badge {vpn_cls}">{vpn_text}</span></div>
      <div class="layer"><span>Kill switch</span><span class="badge {ks_cls}">{ks_txt}</span></div>
      <div class="layer"><span>Tor</span><span class="badge {tor_cls}">{tor_txt}</span></div>
      <div class="layer"><span>Firefox</span><span class="badge {ff_cls}">{ff_txt}</span></div>
      <div class="layer"><span>Fingerprint</span><span class="badge {fp_cls}">{fp_txt}</span></div>
      <div class="layer"><span>{tel_lbl}</span><span class="badge {tel_cls}">{tel_txt}</span></div>
      <div class="layer"><span>{tr_lbl}</span><span class="badge {tr_cls}">{tr_txt}</span></div>
    </div>
  </section>

  <section class="card">
    <h2>{ks_heading}</h2>
    <div class="kv-grid">
      <div><span class="k">Kill switch:</span> <span class="badge {ks_cls}">{ks_txt}</span></div>
      <div><span class="k">Panic hold:</span> <span class="v">{panic_hold}</span></div>
      <div><span class="k">Filters:</span> <span class="v">{filters_count}</span></div>
    </div>
  </section>

  <section class="card">
    <h2>{browsers_heading}</h2>
    <div class="kv-grid">
      <div><span class="k">Tor:</span> <span class="badge {tor_cls}">{tor_txt}</span></div>
      <div><span class="k">Firefox:</span> <span class="badge {ff_cls}">{ff_txt}</span></div>
      <div><span class="k">Fingerprint:</span> <span class="badge {fp_cls}">{fp_txt}</span></div>
      <div><span class="k">{sess_lbl}</span> <span class="v">{sess_browser} ({sess_state})</span></div>
    </div>
  </section>

  <section class="card">
    <h2>{network_heading}</h2>
    {network_html}
  </section>

  <footer>
    <p>{sanitized_note}</p>
    <p>{footer_note}</p>
  </footer>
</div>
</body>
</html>
"#,
        lang_code = if lang == Lang::PtBr { "pt-BR" } else { "en" },
        generated_utc = html_escape(input.generated_utc),
        mode_label = html_escape(input.mode.label()),
        tel_lbl = html_escape(
            i18n::t(lang, "label_telemetry")
                .trim()
                .trim_end_matches(':')
        ),
        tr_lbl = html_escape(i18n::t(lang, "label_traces").trim().trim_end_matches(':')),
        panic_hold = input.snapshot.panic_hold,
        sess_lbl = html_escape(i18n::t(lang, "session_browser_prefix").trim()),
        sess_browser = sanitize_and_escape(input, input.session_browser),
        sess_state = sanitize_and_escape(input, input.session_state),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{InterfaceKind, NetworkReport, RouteObservation};
    use crate::{AdapterInfo, HostSnapshot};

    #[test]
    fn base64_encodes_png_header_and_branding_logo() {
        assert_eq!(encode_base64(b"Ketamin"), "S2V0YW1pbg==");
        let b64 = encode_base64(branding::LOGO_64_PNG);
        assert!(b64.starts_with("iVBORw0KGgo"));
    }

    #[test]
    fn sanitize_masks_user_paths_hostnames_and_sids() {
        let raw = r"C:\Users\alice\AppData\Local\KetaminProject | host=WORKSTATION-99 | sid=S-1-5-21-123456789-987654321-111222333-1001 | user=alice";
        let clean = sanitize_report_text(raw, Some("alice"), Some("WORKSTATION-99"));
        assert!(!clean.to_ascii_lowercase().contains("alice"));
        assert!(!clean.to_ascii_lowercase().contains("workstation-99"));
        assert!(!clean.contains("S-1-5-21-123456789"));
        assert!(clean.contains(r"C:\Users\<USER>\AppData"));
        assert!(clean.contains("<HOST>"));
        assert!(clean.contains("<SID>"));
    }

    #[test]
    fn html_bulletin_is_self_contained_has_base64_logo_and_strips_user_paths() {
        let mut snap = StatusSnapshot::initial();
        snap.vpn = VpnView::Connected {
            name: r"Tunnel \Users\bob\vpn".into(),
            luid: 42,
        };
        let status = Status {
            milestone: "0.4.0-dev".into(),
            protected: false,
            host: HostSnapshot {
                windows: "Windows 10 Pro 22H2 (HOST-XYZ S-1-5-21-11-22-33-1000)".into(),
                adapters: vec![AdapterInfo {
                    name: r"Adapter C:\Users\bob\cfg".into(),
                    up: true,
                    index: 1,
                    luid: 42,
                    kind: InterfaceKind::Tunnel,
                }],
                warnings: vec![],
                network: NetworkReport {
                    assessment: RouteAssessment::VirtualEgress,
                    candidate_luids: vec![42],
                    routes: vec![RouteObservation {
                        destination: "1.1.1.1".into(),
                        interface_luid: Some(42),
                        error: None,
                    }],
                    ras_active_connections: Some(1),
                    ras_query_error: None,
                    leak_test_performed: false,
                },
            },
            kill_switch: "INATIVO".into(),
            dns: "NAO VERIFICADO".into(),
            browser: "NAO GERENCIADO".into(),
            telemetry: "NAO VERIFICADO".into(),
        };

        for lang in [Lang::PtBr, Lang::En] {
            let html = render_security_bulletin_html(&ReportInput {
                lang,
                mode: Mode::Strict,
                snapshot: &snap,
                status: Some(&status),
                session_browser: "Firefox",
                session_state: "INATIVA",
                generated_utc: "2026-11-25T16:30:00Z",
                user_hint: Some("bob"),
                host_hint: Some("HOST-XYZ"),
            });
            assert!(html.contains("<!DOCTYPE html>"));
            assert!(html.contains("#18181C"));
            assert!(html.contains("#FF2D78"));
            assert!(html.contains("data:image/png;base64,iVBORw0KGgo"));
            assert!(
                html.contains(r#"<link rel="icon" type="image/png" href="data:image/png;base64,"#)
            );
            assert!(!html.to_ascii_lowercase().contains("bob"));
            assert!(!html.to_ascii_lowercase().contains("host-xyz"));
            assert!(!html.contains("S-1-5-21-11-22-33-1000"));
        }
    }
}
