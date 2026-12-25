//! Launch at login, per platform, as real files and one documented command.
//!
//! The user asks for this once and expects it to survive a reboot, so the code
//! writes the platform's own mechanism:
//!
//! * Linux: an XDG autostart entry, `~/.config/autostart/zeronet.desktop`.
//! * macOS: a user LaunchAgent, `~/Library/LaunchAgents/dev.zeronet.app.plist`.
//! * Windows: a `Run` value under `HKCU`, written by the `reg` command the
//!   plan returns (writing the registry directly would need a Windows-only
//!   dependency, and the command is the platform's own tool).
//!
//! [`LoginItem::apply`] performs the file writes and returns the command, if
//! any, that the caller must still run; [`LoginItem::remove`] undoes it.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::error::VpnError;

const AUTOSTART_ID: &str = "zeronet.desktop";
const AGENT_ID: &str = "dev.zeronet.app.plist";
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const WINDOWS_VALUE: &str = "ZeroNet";

/// What to launch at login: the executable, its arguments, and the user's
/// home directory (passed in so a test can use a temporary one).
#[derive(Debug, Clone)]
pub struct LoginItem {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub home: PathBuf,
}

impl LoginItem {
    pub fn new(exe: impl Into<PathBuf>, home: impl Into<PathBuf>) -> Self {
        Self {
            exe: exe.into(),
            args: Vec::new(),
            home: home.into(),
        }
    }

    fn command_line(&self) -> String {
        let mut parts = vec![self.exe.display().to_string()];
        parts.extend(self.args.iter().cloned());
        parts.join(" ")
    }

    /// Linux: the autostart entry's path and exact contents.
    pub fn linux_entry(&self) -> (PathBuf, String) {
        let path = self
            .home
            .join(".config")
            .join("autostart")
            .join(AUTOSTART_ID);
        let contents = format!(
            "[Desktop Entry]\nType=Application\nName=ZeroNet\nComment=Private connection helper\nExec={}\nTerminal=false\nStartupNotify=false\nX-GNOME-Autostart-enabled=true\n",
            self.command_line()
        );
        (path, contents)
    }

    /// macOS: the LaunchAgent's path and exact contents.
    pub fn macos_agent(&self) -> (PathBuf, String) {
        let path = self
            .home
            .join("Library")
            .join("LaunchAgents")
            .join(AGENT_ID);
        let mut args = String::new();
        for arg in std::iter::once(self.exe.display().to_string()).chain(self.args.iter().cloned())
        {
            args.push_str(&format!("        <string>{}</string>\n", xml_escape(&arg)));
        }
        let contents = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>dev.zeronet.app</string>\n    <key>ProgramArguments</key>\n    <array>\n{args}    </array>\n    <key>RunAtLoad</key>\n    <true/>\n</dict>\n</plist>\n"
        );
        (path, contents)
    }

    /// Windows: the exact `reg` command, which the caller runs elevated only
    /// if the user's own hive needs it (it does not: HKCU is the user's).
    pub fn windows_command(&self) -> String {
        format!(
            "reg add \"{WINDOWS_RUN_KEY}\" /v {WINDOWS_VALUE} /t REG_SZ /d \"{}\" /f",
            self.command_line()
        )
    }

    /// Write the platform's file and return a command that still needs
    /// running, if any.
    pub fn apply(&self, platform: crate::firewall::Platform) -> Result<Option<String>, VpnError> {
        match platform {
            crate::firewall::Platform::Linux => {
                let (path, contents) = self.linux_entry();
                write_private(&path, &contents)?;
                Ok(None)
            }
            crate::firewall::Platform::Macos => {
                let (path, contents) = self.macos_agent();
                write_private(&path, &contents)?;
                Ok(None)
            }
            crate::firewall::Platform::Windows => Ok(Some(self.windows_command())),
            crate::firewall::Platform::Other => Err(VpnError::Unsupported("launch at login")),
        }
    }

    /// Undo [`LoginItem::apply`]. Missing files are not an error: the desired
    /// end state is "not registered".
    pub fn remove(&self, platform: crate::firewall::Platform) -> Result<Option<String>, VpnError> {
        match platform {
            crate::firewall::Platform::Linux | crate::firewall::Platform::Macos => {
                let path = if platform == crate::firewall::Platform::Linux {
                    self.linux_entry().0
                } else {
                    self.macos_agent().0
                };
                match fs::remove_file(path) {
                    Ok(()) => Ok(None),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(VpnError::Storage(error.to_string())),
                }
            }
            crate::firewall::Platform::Windows => Ok(Some(format!(
                "reg delete \"{WINDOWS_RUN_KEY}\" /v {WINDOWS_VALUE} /f"
            ))),
            crate::firewall::Platform::Other => Err(VpnError::Unsupported("launch at login")),
        }
    }

    /// Whether the platform's registration is present.
    pub fn is_enabled(&self, platform: crate::firewall::Platform) -> bool {
        match platform {
            crate::firewall::Platform::Linux => self.linux_entry().0.exists(),
            crate::firewall::Platform::Macos => self.macos_agent().0.exists(),
            // The registry is not readable without the Windows-only API, so
            // the saved setting is the answer there.
            _ => false,
        }
    }
}

fn write_private(path: &Path, contents: &str) -> Result<(), VpnError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| VpnError::Storage(e.to_string()))?;
    }
    fs::write(path, contents).map_err(|e| VpnError::Storage(e.to_string()))
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Platform;

    fn item(home: &Path) -> LoginItem {
        let mut item = LoginItem::new("/opt/zeronet/zeronet-gui", home);
        item.args = vec!["--minimized".into()];
        item
    }

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zero-vpn-login-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn linux_writes_and_removes_a_desktop_entry() {
        let home = temp_home("linux");
        let item = item(&home);
        let (path, contents) = item.linux_entry();
        assert_eq!(path, home.join(".config/autostart/zeronet.desktop"));
        assert!(contents.contains("Exec=/opt/zeronet/zeronet-gui --minimized"));
        assert!(contents.contains("[Desktop Entry]"));
        assert_eq!(item.apply(Platform::Linux).unwrap(), None);
        assert!(item.is_enabled(Platform::Linux));
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
        item.remove(Platform::Linux).unwrap();
        assert!(!item.is_enabled(Platform::Linux));
        item.remove(Platform::Linux).unwrap();
    }

    #[test]
    fn macos_writes_a_launch_agent_with_escaped_args() {
        let home = temp_home("macos");
        let mut item = item(&home);
        item.args = vec!["--profile".into(), "a&b<c>".into()];
        let (path, contents) = item.macos_agent();
        assert!(path.ends_with("Library/LaunchAgents/dev.zeronet.app.plist"));
        assert!(contents.contains("<key>RunAtLoad</key>"));
        assert!(contents.contains("a&amp;b&lt;c&gt;"));
        assert!(!contents.contains("a&b<c>"));
        item.apply(Platform::Macos).unwrap();
        assert!(path.exists());
        item.remove(Platform::Macos).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn windows_returns_a_registry_command_and_never_a_fake_file() {
        let home = temp_home("windows");
        let item = item(&home);
        let command = item.apply(Platform::Windows).unwrap().unwrap();
        assert!(command
            .starts_with("reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\""));
        assert!(command.contains("/v ZeroNet"));
        assert!(command.contains("/d \"/opt/zeronet/zeronet-gui --minimized\""));
        let remove = item.remove(Platform::Windows).unwrap().unwrap();
        assert!(remove.contains("reg delete"));
    }

    #[test]
    fn an_unsupported_platform_says_so() {
        let home = temp_home("other");
        assert!(item(&home).apply(Platform::Other).is_err());
    }
}
