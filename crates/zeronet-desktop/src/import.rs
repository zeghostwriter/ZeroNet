//! Importing profiles from pasted text.
//!
//! This is the pipeline the terminal app keeps inside its binary
//! (`import_content` in `zeronet-tui/src/main.rs`), rebuilt here on the
//! shared libraries so the window can import exactly like the terminal:
//! share links (plain or base64-wrapped), Xray JSON, sing-box-shaped JSON
//! (via its links), and — handled by the app — subscription URLs fetched
//! first and then run through the same path.
//!
//! Nothing is stored until it compiles: every candidate is checked with
//! `validate_profile` under the engine options that will actually run it,
//! so a profile cannot sit in the list looking fine and only fail at
//! connect time.

use zeronet_tui::daemon::{validate_profile, EngineOptions};

/// The settings the import preset is built from.
#[derive(Debug, Clone)]
pub struct ImportSettings {
    pub socks_port: u16,
    pub http_port: u16,
    pub remote_dns: String,
    pub anti_sanction: String,
}

impl ImportSettings {
    pub fn options(&self) -> EngineOptions {
        EngineOptions {
            socks_port: self.socks_port,
            http_port: self.http_port,
            ..EngineOptions::default()
        }
    }
}

/// One profile ready to store.
#[derive(Debug, Clone)]
pub struct ImportedProfile {
    pub remark: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub json: String,
}

/// What an import found. Partial success is reported, not hidden: the
/// profiles that compiled are importable and the rest are named.
#[derive(Debug, Default)]
pub struct ImportReport {
    pub profiles: Vec<ImportedProfile>,
    pub skipped: usize,
    pub first_problem: Option<String>,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        let n = self.profiles.len();
        let noun = if n == 1 { "profile" } else { "profiles" };
        match (n, self.skipped) {
            (0, _) => format!(
                "Nothing importable: {}",
                self.first_problem
                    .as_deref()
                    .unwrap_or("that text has no configs")
            ),
            (_, 0) => format!("Imported {n} {noun}."),
            _ => format!(
                "Imported {n} {noun}, skipped {} that would not run.",
                self.skipped
            ),
        }
    }
}

/// Import everything importable in `text`. Never panics on bad input.
pub fn import_text(text: &str, settings: &ImportSettings) -> ImportReport {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    let options = settings.options();
    let mut report = ImportReport::default();

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        match zeronet_tui::json_import::profiles_from_json(trimmed) {
            Ok(profiles) => {
                for entry in profiles {
                    match entry {
                        Ok(p) => match validate_profile(&p.json, &options) {
                            Ok(()) => report.profiles.push(ImportedProfile {
                                remark: p.remark,
                                protocol: p.protocol,
                                address: p.address,
                                port: p.port,
                                json: p.json,
                            }),
                            Err(reason) => {
                                report.skipped += 1;
                                report
                                    .first_problem
                                    .get_or_insert_with(|| format!("{}: {reason}", p.remark));
                            }
                        },
                        Err(reason) => {
                            report.skipped += 1;
                            report.first_problem.get_or_insert(reason);
                        }
                    }
                }
                return report;
            }
            Err(reason) => {
                // Valid JSON in a shape a link can express (a sing-box
                // config, a panel's outbound list) imports as its links.
                if let Some(links) = zero_discovery::json_subscription::links_from_json(trimmed)
                    .filter(|links| !links.is_empty())
                {
                    return import_text(&links.join("\n"), settings);
                }
                report.first_problem = Some(reason);
                return report;
            }
        }
    }

    let parsed = zero_config::parse_subscription(trimmed);
    if parsed.is_empty() {
        report.first_problem = Some("that text has no configs".into());
        return report;
    }
    for entry in parsed {
        match entry {
            Ok(link) => match profile_from_link(&link, settings, &options) {
                Ok(profile) => report.profiles.push(profile),
                Err(reason) => {
                    report.skipped += 1;
                    report.first_problem.get_or_insert(reason);
                }
            },
            Err(reason) => {
                report.skipped += 1;
                report.first_problem.get_or_insert(reason);
            }
        }
    }
    report
}

/// A share link turned into a runnable profile, or the reason it is not.
fn profile_from_link(
    link: &zero_config::ShareLink,
    settings: &ImportSettings,
    options: &EngineOptions,
) -> Result<ImportedProfile, String> {
    let proto_name = link.outbound.protocol.name().to_string();
    let preset = zero_config::IranPreset {
        outbounds: zero_config::presets::outbounds_from_links([link.link.as_str()]),
        socks_port: settings.socks_port,
        http_port: Some(settings.http_port),
        remote_dns: zero_config::RemoteDns::parse(&settings.remote_dns)
            .unwrap_or(zero_config::RemoteDns::Auto),
        local_dns: zero_config::LocalDns::Google,
        anti_sanction_dns: zero_config::AntiSanctionDns::parse(&settings.anti_sanction)
            .unwrap_or(zero_config::AntiSanctionDns::Auto),
        manage_assets: false,
        ..zero_config::IranPreset::default()
    };
    let json = serde_json::to_string_pretty(&preset.build())
        .map_err(|e| format!("could not build the config: {e}"))?;

    let remark = if link.remark.trim().is_empty() {
        format!("{}-Node", proto_name.to_uppercase())
    } else {
        link.remark.clone()
    };
    validate_profile(&json, options).map_err(|reason| format!("{remark}: {reason}"))?;

    let (address, port) = link
        .outbound
        .endpoint()
        .map(|(address, port)| (address.host_string(), port))
        .unwrap_or_else(|| endpoint_of(&link.outbound));
    Ok(ImportedProfile {
        remark,
        protocol: proto_name,
        address,
        port,
        json,
    })
}

fn endpoint_of(outbound: &zero_config::Outbound) -> (String, u16) {
    use zero_config::OutboundProtocol as P;
    match &outbound.protocol {
        P::Vless(v) => (v.address.to_string(), v.port),
        P::Trojan(t) => (t.address.to_string(), t.port),
        P::Shadowsocks(s) => (s.address.to_string(), s.port),
        P::Vmess(m) => (m.address.to_string(), m.port),
        P::Tide(t) => (t.address.to_string(), t.port),
        P::MasterDns(m) => (m.domain.to_string(), 53),
        _ => ("proxy".into(), 443),
    }
}

/// If `text` is exactly one http(s) URL, it is a subscription: the app
/// fetches it (only then does anything leave the machine) and imports the
/// body through the same pipeline.
pub fn subscription_url(text: &str) -> Option<String> {
    let t = text.trim();
    if t.contains(char::is_whitespace) {
        return None;
    }
    if t.starts_with("https://") || t.starts_with("http://") {
        Some(t.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ImportSettings {
        ImportSettings {
            socks_port: 10808,
            http_port: 10809,
            remote_dns: "auto".into(),
            anti_sanction: "auto".into(),
        }
    }

    const VLESS: &str = "vless://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d@1.2.3.4:443?security=reality&sni=a.com&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=ab&type=tcp#Test%20Node";

    #[test]
    fn a_share_link_imports_with_its_name_and_endpoint() {
        let report = import_text(VLESS, &settings());
        assert_eq!(
            report.profiles.len(),
            1,
            "problem: {:?}",
            report.first_problem
        );
        let p = &report.profiles[0];
        assert_eq!(p.remark, "Test Node");
        assert_eq!(p.protocol, "vless");
        assert_eq!(p.address, "1.2.3.4");
        assert_eq!(p.port, 443);
        assert!(p.json.contains("vless"), "json = {}", p.json);
        assert_eq!(report.skipped, 0);
    }

    #[test]
    fn garbage_imports_nothing_and_says_why() {
        let report = import_text("hello there, no configs here", &settings());
        assert!(report.profiles.is_empty());
        assert!(report.first_problem.is_some());
        assert!(report.summary().starts_with("Nothing importable"));
    }

    #[test]
    fn one_bad_link_does_not_sink_the_good_one() {
        let text = format!("this is not a link at all\n{VLESS}");
        let report = import_text(&text, &settings());
        assert_eq!(
            report.profiles.len(),
            1,
            "problem: {:?}",
            report.first_problem
        );
        assert_eq!(report.skipped, 1);
    }

    #[test]
    fn subscription_urls_are_detected_strictly() {
        assert_eq!(
            subscription_url("  https://example.com/sub  ").as_deref(),
            Some("https://example.com/sub")
        );
        assert_eq!(subscription_url("vless://abc@host:443#x"), None);
        assert_eq!(subscription_url("https://a.com/x https://b.com/y"), None);
        assert_eq!(subscription_url(""), None);
    }
}
