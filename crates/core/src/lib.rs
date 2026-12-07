use serde::{Deserialize, Serialize};
pub mod branding;
pub mod firefox;
pub mod hygiene;
pub mod i18n;
pub mod killswitch;
pub mod leak;
pub mod network;
pub mod policy;
pub mod protection;
pub mod report;
pub mod snapshot;
pub mod tor;
pub mod vpn;

pub use firefox::{
    firefox_profile_for_ketamin_mode, firefox_profile_for_mode, FirefoxProfileMode, KetaminMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Reduced,
    Tor,
    Strict,
}
impl Mode {
    pub fn label_in(self, lang: i18n::Lang) -> &'static str {
        match (lang, self) {
            (i18n::Lang::En, Self::Reduced) => "Reduced tracking",
            (i18n::Lang::En, Self::Tor) => "Tor Browser",
            (i18n::Lang::En, Self::Strict) => "Fortress",
            (i18n::Lang::PtBr, Self::Reduced) => "Rastreio reduzido",
            (i18n::Lang::PtBr, Self::Tor) => "Tor Browser",
            (i18n::Lang::PtBr, Self::Strict) => "Fortaleza",
        }
    }
    pub fn label(self) -> &'static str {
        self.label_in(i18n::Lang::detect_default())
    }
    pub fn next(self) -> Self {
        match self {
            Self::Reduced => Self::Tor,
            Self::Tor => Self::Strict,
            Self::Strict => Self::Reduced,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema: u32,
    pub mode: Mode,
    pub name: String,
}
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("perfil excede 4096 bytes")]
    TooLarge,
    #[error("perfil invalido: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("schema ou nome de perfil invalido")]
    Invalid,
}
impl Profile {
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        if text.len() > 4096 {
            return Err(ProfileError::TooLarge);
        }
        let value: Self = toml::from_str(text)?;
        if value.schema != 1
            || value.name.is_empty()
            || value.name.len() > 64
            || value.name.chars().any(char::is_control)
        {
            return Err(ProfileError::Invalid);
        }
        Ok(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub name: String,
    pub up: bool,
    pub index: u32,
    pub luid: u64,
    pub kind: network::InterfaceKind,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub windows: String,
    pub adapters: Vec<AdapterInfo>,
    pub warnings: Vec<String>,
    pub network: network::NetworkReport,
}
pub trait HostAdapter {
    fn inspect(&self) -> HostSnapshot;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub milestone: String,
    pub protected: bool,
    pub host: HostSnapshot,
    pub kill_switch: String,
    pub dns: String,
    pub browser: String,
    pub telemetry: String,
}
pub fn inspect(adapter: &impl HostAdapter) -> Status {
    Status {
        milestone: "M2.2 / catalogo WFP dry-run".into(),
        protected: false,
        host: adapter.inspect(),
        kill_switch: "INATIVO - WFP pendente".into(),
        dns: "NAO VERIFICADO".into(),
        browser: "NAO GERENCIADO - M3/M4".into(),
        telemetry: "NAO ALTERADA - M5".into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub mode: Mode,
    pub mutations: Vec<String>,
    pub intended: Vec<String>,
    pub recovery: Vec<String>,
    pub blockers: Vec<String>,
    pub catalog_version: u32,
    pub applies: bool,
}
pub fn plan_in(mode: Mode, lang: i18n::Lang) -> Plan {
    policy::dry_run_in(mode, &[], lang)
}
pub fn plan(mode: Mode) -> Plan {
    policy::dry_run(mode, &[])
}

pub fn bundled_profiles() -> Result<Vec<Profile>, ProfileError> {
    [
        include_str!("../../../profiles/reduzido.toml"),
        include_str!("../../../profiles/tor.toml"),
        include_str!("../../../profiles/estrito.toml"),
    ]
    .into_iter()
    .map(Profile::parse)
    .collect()
}

/// Treat OS and IPC text as data, never terminal control sequences.
pub fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(256)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake;
    impl HostAdapter for Fake {
        fn inspect(&self) -> HostSnapshot {
            HostSnapshot {
                windows: "fixture".into(),
                adapters: vec![],
                warnings: vec![],
                network: network::NetworkReport::unavailable(),
            }
        }
    }
    #[test]
    fn diagnostics_never_claim_protection() {
        assert!(!inspect(&Fake).protected);
        for mode in [Mode::Reduced, Mode::Tor, Mode::Strict] {
            let p = plan(mode);
            assert!(p.mutations.is_empty());
            assert!(!p.applies);
            assert!(!p.intended.is_empty());
            assert!(!p.blockers.is_empty());
        }
    }
    #[test]
    fn profiles_reject_scripts_and_unknown_fields() {
        assert!(Profile::parse("schema=1\nmode='reduced'\nname='Padrao'").is_ok());
        assert!(Profile::parse("schema=1\nmode='reduced'\nname='x'\ncommand='cmd.exe'").is_err());
        assert!(Profile::parse("schema=2\nmode='reduced'\nname='x'").is_err());
        assert!(Profile::parse(&"x".repeat(4097)).is_err());
    }
    #[test]
    fn terminal_text_cannot_inject_escape_or_bidi() {
        assert_eq!(plain("a\x1b\n\u{202e}b"), "ab");
    }
}
