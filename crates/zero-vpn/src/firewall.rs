//! The kill switch's platform plans: exact commands and rule files, drawn but
//! not run here.
//!
//! A plan is data. Building one needs no privilege; running it needs root (or
//! an administrator / a configured pf anchor), which is why this module can be
//! tested on any host and the execution lives behind the provider. Each plan
//! has three parts:
//!
//! * [`FirewallPlan::files`] files to write first (rule sets for `nft` / `pf`),
//! * [`FirewallPlan::install`] commands that put the rules in force,
//! * [`FirewallPlan::remove`] commands that take them out again.
//!
//! **The fail-closed rule.** Every rule set ends in a catch-all drop and has no
//! accept after it. In [`FirewallMode::Block`] only loopback, the VPN endpoint
//! and (optionally) the local network pass; in [`FirewallMode::TunnelOnly`] the
//! tunnel interface also passes. A tunnel drop switches back to `Block`; it
//! never removes the rules.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::error::VpnError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Macos,
    Windows,
    Other,
}

impl Platform {
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Platform::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Platform::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Platform::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Platform::Other
        }
    }
}

/// What the rule set permits besides loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Tunnel down: only loopback, the VPN endpoint and the local network.
    Block,
    /// Tunnel up: the same, plus traffic leaving through the tunnel.
    TunnelOnly,
}

impl FirewallMode {
    pub fn label(self) -> &'static str {
        match self {
            FirewallMode::Block => "blocked (tunnel down)",
            FirewallMode::TunnelOnly => "tunnel only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedFile {
    pub path: String,
    pub contents: String,
}

/// Everything needed to arm or clear the kill switch on one platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPlan {
    pub platform: Platform,
    pub mode: FirewallMode,
    pub files: Vec<PlannedFile>,
    pub install: Vec<String>,
    pub remove: Vec<String>,
}

/// The facts a plan is built from. They come from the running provider, not
/// from the UI.
#[derive(Debug, Clone)]
pub struct FirewallContext {
    /// The tunnel interface, e.g. `zeronet0`, `utun9`.
    pub interface: String,
    /// The VPN server's address and port. Its traffic must survive the block,
    /// or the tunnel could never come up.
    pub endpoint: SocketAddr,
    /// Local networks to keep reachable, as CIDR strings. Empty means none.
    pub lan: Vec<String>,
    /// The executable that owns the tunnel, for the Windows allow rule.
    pub app_exe: Option<String>,
    /// The Windows outbound policy to restore on removal. Captured by the
    /// executor before install; `None` means "leave the default as block".
    pub previous_windows_policy: Option<String>,
}

impl FirewallContext {
    pub fn new(interface: impl Into<String>, endpoint: SocketAddr) -> Self {
        Self {
            interface: interface.into(),
            endpoint,
            lan: Vec::new(),
            app_exe: None,
            previous_windows_policy: None,
        }
    }

    fn endpoint_ip(&self) -> IpAddr {
        self.endpoint.ip()
    }

    fn valid_lan(&self) -> Result<Vec<String>, VpnError> {
        let mut kept = Vec::new();
        for cidr in &self.lan {
            let cidr = cidr.trim();
            if cidr.is_empty() {
                continue;
            }
            let (ip, prefix) = cidr
                .split_once('/')
                .ok_or_else(|| VpnError::Policy(format!("not a CIDR: {cidr}")))?;
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| VpnError::Policy(format!("not an address: {cidr}")))?;
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| VpnError::Policy(format!("not a prefix: {cidr}")))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return Err(VpnError::Policy(format!("prefix out of range: {cidr}")));
            }
            kept.push(format!("{ip}/{prefix}"));
        }
        Ok(kept)
    }
}

const NFT_PATH: &str = "/run/zeronet/killswitch.nft";
const PF_ANCHOR_PATH: &str = "/etc/pf.anchors/zeronet";
const PF_ANCHOR: &str = "dev.zeronet";
const WINDOWS_RULE: &str = "ZeroNet Kill Switch";

impl FirewallPlan {
    /// Build the plan for one platform and mode.
    pub fn build(
        platform: Platform,
        mode: FirewallMode,
        ctx: &FirewallContext,
    ) -> Result<Self, VpnError> {
        // The interface becomes part of a command and a rule; a name with a
        // space or a quote in it is refused rather than escaped.
        let iface = ctx.interface.trim();
        if iface.is_empty()
            || iface.len() > 15
            || !iface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(VpnError::Policy(format!(
                "not an interface name: {iface:?}"
            )));
        }
        match platform {
            Platform::Linux => Self::linux(mode, ctx),
            Platform::Macos => Self::macos(mode, ctx),
            Platform::Windows => Self::windows(mode, ctx),
            Platform::Other => Err(VpnError::Unsupported("the kill switch on this platform")),
        }
    }

    /// nftables. The table is `inet`, so one rule set covers IPv4 and IPv6:
    /// an IPv6 packet has no accept unless it leaves through the tunnel.
    fn linux(mode: FirewallMode, ctx: &FirewallContext) -> Result<Self, VpnError> {
        let lan = ctx.valid_lan()?;
        let endpoint = ctx.endpoint_ip();
        let port = ctx.endpoint.port();
        let mut rules = String::new();
        rules.push_str("# ZeroNet kill switch. Generated; do not edit by hand.\n");
        rules.push_str(&format!("# mode: {}\n", mode.label()));
        rules.push_str("table inet zeronet_ks\n");
        rules.push_str("delete table inet zeronet_ks\n");
        rules.push_str("table inet zeronet_ks {\n");
        rules.push_str("  chain output {\n");
        rules.push_str("    type filter hook output priority 0; policy drop;\n");
        rules.push_str("    oifname \"lo\" accept\n");
        rules.push_str("    ct state established,related accept\n");
        for cidr in &lan {
            rules.push_str(&format!("    ip daddr {cidr} accept\n"));
        }
        match endpoint {
            IpAddr::V4(ip) => {
                rules.push_str(&format!("    ip daddr {ip} udp dport {port} accept\n"))
            }
            IpAddr::V6(ip) => {
                rules.push_str(&format!("    ip6 daddr {ip} udp dport {port} accept\n"))
            }
        }
        if mode == FirewallMode::TunnelOnly {
            rules.push_str(&format!("    oifname \"{}\" accept\n", ctx.interface));
        }
        rules.push_str("  }\n");
        rules.push_str("}\n");
        Ok(Self {
            platform: Platform::Linux,
            mode,
            files: vec![PlannedFile {
                path: NFT_PATH.into(),
                contents: rules,
            }],
            install: vec!["mkdir -p /run/zeronet".into(), format!("nft -f {NFT_PATH}")],
            // Removing the table is the only way to open the network again,
            // and it is only ever reached by an explicit clear.
            remove: vec!["nft delete table inet zeronet_ks".into()],
        })
    }

    /// pf on macOS. Pass rules come first and the catch-all block is last:
    /// with `quick`, the first matching rule wins, so ordering is the policy.
    fn macos(mode: FirewallMode, ctx: &FirewallContext) -> Result<Self, VpnError> {
        let lan = ctx.valid_lan()?;
        let endpoint = ctx.endpoint_ip();
        let port = ctx.endpoint.port();
        let mut rules = String::new();
        rules.push_str("# ZeroNet kill switch. Generated; do not edit by hand.\n");
        rules.push_str(&format!("# mode: {}\n", mode.label()));
        rules.push_str("pass out quick on lo0 all\n");
        for cidr in &lan {
            rules.push_str(&format!("pass out quick to {cidr} all\n"));
        }
        rules.push_str(&format!(
            "pass out quick proto udp from any to {endpoint} port {port}\n"
        ));
        if mode == FirewallMode::TunnelOnly {
            rules.push_str(&format!("pass out quick on {} all\n", ctx.interface));
        }
        rules.push_str("block drop out quick all\n");
        Ok(Self {
            platform: Platform::Macos,
            mode,
            files: vec![PlannedFile {
                path: PF_ANCHOR_PATH.into(),
                contents: rules,
            }],
            install: vec![
                format!("pfctl -a {PF_ANCHOR} -f {PF_ANCHOR_PATH}"),
                "pfctl -e".into(),
            ],
            // The anchor must also be referenced once from /etc/pf.conf:
            //   anchor "dev.zeronet"
            // That line is a documented manual step; the rule set itself is
            // flushed here.
            remove: vec![format!("pfctl -a {PF_ANCHOR} -F rules")],
        })
    }

    /// Windows. Block rules outrank allow rules in the Windows Firewall, so a
    /// "block everything" rule would also block the tunnel. The plan instead
    /// switches the outbound default policy to block and adds narrow allows,
    /// restoring the captured policy on removal.
    ///
    /// The interface is matched by address family and the tunnel's own
    /// adapter is allowed by the program that owns it: Windows firewall rules
    /// do not match a tunnel by interface name.
    fn windows(mode: FirewallMode, ctx: &FirewallContext) -> Result<Self, VpnError> {
        let lan = ctx.valid_lan()?;
        let endpoint = ctx.endpoint_ip();
        let exe = ctx.app_exe.as_deref().ok_or_else(|| {
            VpnError::Policy("the Windows plan needs the tunnel executable".into())
        })?;
        if exe.contains('"') || exe.chars().any(char::is_control) {
            return Err(VpnError::Policy(format!("not an executable path: {exe:?}")));
        }
        let mut install = vec![
            format!("netsh advfirewall firewall delete rule name=\"{WINDOWS_RULE}\" dir=out"),
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound".into(),
        ];
        let mut allow = |remote: String, label: &str| {
            install.push(format!(
                "netsh advfirewall firewall add rule name=\"{WINDOWS_RULE} {label}\" dir=out action=allow {remote} profile=any enable=yes"
            ));
        };
        allow("remoteip=127.0.0.1,::1".into(), "loopback");
        allow(format!("remoteip={endpoint}"), "endpoint");
        for cidr in &lan {
            allow(format!("remoteip={cidr}"), "lan");
        }
        allow(format!("program=\"{exe}\""), "engine");
        let _ = mode; // the default-block policy covers both modes; the tunnel is the engine's.
        let restore = ctx
            .previous_windows_policy
            .clone()
            .unwrap_or_else(|| "blockinbound,allowoutbound".into());
        let remove = vec![
            format!("netsh advfirewall firewall delete rule name=\"{WINDOWS_RULE} \""),
            format!("netsh advfirewall set allprofiles firewallpolicy {restore}"),
        ];
        Ok(Self {
            platform: Platform::Windows,
            mode,
            files: Vec::new(),
            install,
            remove,
        })
    }

    /// Whether this plan keeps the fail-closed guarantee: a catch-all drop
    /// (or a block default) with no later accept.
    pub fn fails_closed(&self) -> bool {
        match self.platform {
            Platform::Linux => self
                .files
                .iter()
                .any(|file| file.contents.contains("policy drop")),
            Platform::Macos => self.files.iter().any(|file| {
                let lines: Vec<&str> = file
                    .contents
                    .lines()
                    .filter(|line| !line.trim_start().starts_with('#'))
                    .collect();
                match lines
                    .iter()
                    .rposition(|line| line.starts_with("block drop"))
                {
                    Some(last_block) => !lines[last_block..]
                        .iter()
                        .any(|line| line.starts_with("pass")),
                    None => false,
                }
            }),
            Platform::Windows => self
                .install
                .iter()
                .any(|cmd| cmd.contains("firewallpolicy blockinbound,blockoutbound")),
            Platform::Other => false,
        }
    }
}

/// Runs the commands and writes the rule files a plan names.
///
/// It is a trait so the executor can be tested without root: the fake records
/// calls and can fail at a chosen one, which is how the fail-closed path is
/// exercised.
pub trait CommandRunner {
    fn write_file(&mut self, path: &str, contents: &str) -> Result<(), String>;
    fn run(&mut self, command: &str) -> Result<(), String>;
}

/// Put a plan in force. Files are written before any command runs.
///
/// On error the caller must assume the rules may be partly in place and keep
/// the kill switch in `Block`: this function never removes anything.
pub fn install(plan: &FirewallPlan, runner: &mut dyn CommandRunner) -> Result<(), VpnError> {
    if !plan.fails_closed() {
        return Err(VpnError::Policy(
            "refusing to install a plan that does not fail closed".into(),
        ));
    }
    for file in &plan.files {
        runner
            .write_file(&file.path, &file.contents)
            .map_err(VpnError::Policy)?;
    }
    for command in &plan.install {
        runner.run(command).map_err(VpnError::Policy)?;
    }
    Ok(())
}

/// Take a plan out. Only call this after the tunnel is down and the user asked.
pub fn uninstall(plan: &FirewallPlan, runner: &mut dyn CommandRunner) -> Result<(), VpnError> {
    for command in &plan.remove {
        runner.run(command).map_err(VpnError::Policy)?;
    }
    Ok(())
}

/// The real runner: commands from a plan are generated from validated values
/// (interface names, parsed addresses, CIDRs), never from user text, and are
/// split on whitespace with no shell involved.
#[derive(Debug, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn write_file(&mut self, path: &str, contents: &str) -> Result<(), String> {
        std::fs::write(path, contents).map_err(|error| format!("{path}: {error}"))
    }

    fn run(&mut self, command: &str) -> Result<(), String> {
        let mut parts = command.split_whitespace();
        let program = parts.next().ok_or_else(|| "empty command".to_string())?;
        let status = std::process::Command::new(program)
            .args(parts)
            .status()
            .map_err(|error| format!("{program}: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{command}: exit {status}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> FirewallContext {
        let mut ctx = FirewallContext::new("zeronet0", "203.0.113.5:51820".parse().unwrap());
        ctx.lan = vec!["192.168.1.0/24".into(), "10.0.0.0/8".into()];
        ctx.app_exe = Some("/usr/bin/zeronet-tui".into());
        ctx
    }

    #[test]
    fn linux_block_has_a_drop_policy_endpoint_and_no_tunnel_accept() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx()).unwrap();
        let rules = &plan.files[0].contents;
        assert!(rules.contains("policy drop"));
        assert!(rules.contains("ip daddr 203.0.113.5 udp dport 51820 accept"));
        assert!(rules.contains("ip daddr 192.168.1.0/24 accept"));
        assert!(!rules.contains("oifname \"zeronet0\" accept"));
        assert!(rules.contains("oifname \"lo\" accept"));
        assert!(plan.fails_closed());
        assert_eq!(
            plan.install.last().unwrap(),
            "nft -f /run/zeronet/killswitch.nft"
        );
        assert_eq!(plan.remove, ["nft delete table inet zeronet_ks"]);
    }

    #[test]
    fn linux_tunnel_only_adds_exactly_the_interface() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::TunnelOnly, &ctx()).unwrap();
        let rules = &plan.files[0].contents;
        assert!(rules.contains("oifname \"zeronet0\" accept"));
        // The tunnel accept must come before the chain closes, and the
        // policy is still drop.
        let tunnel = rules.find("oifname \"zeronet0\" accept").unwrap();
        let close = rules.find("  }\n}").unwrap();
        assert!(tunnel < close);
        assert!(rules.contains("policy drop"));
    }

    #[test]
    fn linux_covers_ipv6_by_using_an_inet_table() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx()).unwrap();
        assert!(plan.files[0].contents.contains("table inet zeronet_ks"));
    }

    #[test]
    fn a_v6_endpoint_gets_a_v6_rule() {
        let mut ctx = ctx();
        ctx.endpoint = "[2001:db8::5]:51820".parse().unwrap();
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx).unwrap();
        assert!(plan.files[0]
            .contents
            .contains("ip6 daddr 2001:db8::5 udp dport 51820 accept"));
    }

    #[test]
    fn macos_catch_all_block_is_last() {
        for mode in [FirewallMode::Block, FirewallMode::TunnelOnly] {
            let plan = FirewallPlan::build(Platform::Macos, mode, &ctx()).unwrap();
            let lines: Vec<&str> = plan.files[0]
                .contents
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .collect();
            assert!(lines
                .last()
                .unwrap()
                .starts_with("block drop out quick all"));
            assert!(plan.fails_closed());
            assert!(plan.remove[0].contains("pfctl -a dev.zeronet -F rules"));
        }
    }

    #[test]
    fn windows_uses_a_block_default_and_narrow_allows() {
        let plan = FirewallPlan::build(Platform::Windows, FirewallMode::Block, &ctx()).unwrap();
        assert!(plan
            .install
            .iter()
            .any(|c| c.contains("blockinbound,blockoutbound")));
        assert!(plan
            .install
            .iter()
            .any(|c| c.contains("remoteip=203.0.113.5")));
        assert!(plan
            .install
            .iter()
            .any(|c| c.contains("program=\"/usr/bin/zeronet-tui\"")));
        assert!(plan
            .install
            .iter()
            .any(|c| c.contains("remoteip=127.0.0.1,::1")));
        assert!(plan.fails_closed());
        // Removal restores the captured policy, never leaves the default block.
        let mut ctx = ctx();
        ctx.previous_windows_policy = Some("blockinbound,allowoutbound".into());
        let plan = FirewallPlan::build(Platform::Windows, FirewallMode::Block, &ctx).unwrap();
        assert!(plan
            .remove
            .iter()
            .any(|c| c.ends_with("blockinbound,allowoutbound")));
    }

    #[test]
    fn windows_without_an_executable_is_an_error_not_a_guess() {
        let mut ctx = ctx();
        ctx.app_exe = None;
        assert!(FirewallPlan::build(Platform::Windows, FirewallMode::Block, &ctx).is_err());
    }

    #[test]
    fn a_bad_lan_range_is_rejected() {
        let mut ctx = ctx();
        ctx.lan = vec!["192.168.1.0/99".into()];
        assert!(FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx).is_err());
        ctx.lan = vec!["not-a-network".into()];
        assert!(FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx).is_err());
    }

    #[test]
    fn an_empty_interface_is_rejected_on_every_platform() {
        let mut ctx = ctx();
        ctx.interface = "  ".into();
        for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
            assert!(FirewallPlan::build(platform, FirewallMode::Block, &ctx).is_err());
        }
    }

    #[derive(Default)]
    struct Fake {
        files: Vec<(String, String)>,
        commands: Vec<String>,
        fail_at: Option<usize>,
    }

    impl CommandRunner for Fake {
        fn write_file(&mut self, path: &str, contents: &str) -> Result<(), String> {
            self.files.push((path.into(), contents.into()));
            Ok(())
        }
        fn run(&mut self, command: &str) -> Result<(), String> {
            self.commands.push(command.into());
            if self.fail_at == Some(self.commands.len()) {
                return Err("simulated firewall error".into());
            }
            Ok(())
        }
    }

    #[test]
    fn install_writes_the_rules_then_runs_the_commands() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx()).unwrap();
        let mut fake = Fake::default();
        install(&plan, &mut fake).unwrap();
        assert_eq!(fake.files[0].0, "/run/zeronet/killswitch.nft");
        assert_eq!(
            fake.commands,
            [
                "mkdir -p /run/zeronet",
                "nft -f /run/zeronet/killswitch.nft"
            ]
        );
    }

    #[test]
    fn a_failed_install_never_clears_anything() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx()).unwrap();
        let mut fake = Fake {
            fail_at: Some(2),
            ..Fake::default()
        };
        assert!(install(&plan, &mut fake).is_err());
        assert!(
            fake.commands.iter().all(|c| !c.contains("delete")),
            "install must not remove rules"
        );
    }

    #[test]
    fn uninstall_runs_only_the_remove_commands() {
        let plan = FirewallPlan::build(Platform::Linux, FirewallMode::TunnelOnly, &ctx()).unwrap();
        let mut fake = Fake::default();
        uninstall(&plan, &mut fake).unwrap();
        assert_eq!(fake.commands, ["nft delete table inet zeronet_ks"]);
        assert!(fake.files.is_empty());
    }

    #[test]
    fn a_plan_that_does_not_fail_closed_is_never_installed() {
        let mut plan = FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx()).unwrap();
        plan.files.clear();
        let mut fake = Fake::default();
        assert!(install(&plan, &mut fake).is_err());
        assert!(fake.commands.is_empty());
    }

    #[test]
    fn an_interface_with_shell_metacharacters_is_refused() {
        let mut ctx = ctx();
        ctx.interface = "wg0; rm -rf /".into();
        assert!(FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx).is_err());
        ctx.interface = "wg0".into();
        assert!(FirewallPlan::build(Platform::Linux, FirewallMode::Block, &ctx).is_ok());
    }

    #[test]
    fn unsupported_platform_says_so() {
        let err = FirewallPlan::build(Platform::Other, FirewallMode::Block, &ctx()).unwrap_err();
        assert!(matches!(err, VpnError::Unsupported(_)));
    }
}
