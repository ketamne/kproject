//! Internacionalizacao (pt-BR e en) carregada a partir de arquivos de idioma (`locales/pt-BR.json`
//! e `locales/en.json`), conforme a regra de idiomas em `AGENTS.md`.
//!
//! - Todos os textos visiveis da interface ficam nos arquivos de idioma, um por lingua.
//! - Idioma padrao segue o idioma do sistema/ambiente (`pt-BR` quando portugues, `en` como reserva),
//!   podendo ser trocado manualmente em tempo de execucao (`/idioma` / `/lang`).
//! - Testes unitarios garantem que todas as chaves existem nos dois arquivos e sem valores vazios.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, sync::OnceLock};

const PT_BR_JSON: &str = include_str!("../locales/pt-BR.json");
const EN_JSON: &str = include_str!("../locales/en.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Lang {
    #[default]
    PtBr,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Self::PtBr => "pt-BR",
            Self::En => "en",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::PtBr => Self::En,
            Self::En => Self::PtBr,
        }
    }

    pub fn from_tag(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("pt") {
            Self::PtBr
        } else {
            Self::En
        }
    }

    /// Detecta o idioma preferido a partir de `KETAMIN_LANG`, com padrão em Inglês (`en`).
    pub fn detect_default() -> Self {
        if let Ok(explicit) = env::var("KETAMIN_LANG") {
            if !explicit.trim().is_empty() {
                return Self::from_tag(&explicit);
            }
        }
        Self::En
    }
}

fn pt_br_map() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(PT_BR_JSON).expect("locales/pt-BR.json deve ser JSON valido")
    })
}

fn en_map() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| serde_json::from_str(EN_JSON).expect("locales/en.json deve ser JSON valido"))
}

/// Retorna o texto traduzido para a chave solicitada no idioma escolhido (com fallback para `en`).
pub fn t(lang: Lang, key: &'static str) -> &'static str {
    let map = match lang {
        Lang::PtBr => pt_br_map(),
        Lang::En => en_map(),
    };
    if let Some(value) = map.get(key) {
        return value.as_str();
    }
    if let Some(fallback) = en_map().get(key) {
        return fallback.as_str();
    }
    key
}

/// Retorna os mapas completos de `pt-BR` e `en` para inspecao e testes de paridade de chaves.
pub fn catalog_maps() -> (
    &'static BTreeMap<String, String>,
    &'static BTreeMap<String, String>,
) {
    (pt_br_map(), en_map())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_locale_key_exists_in_both_pt_br_and_en_and_is_non_empty() {
        let (pt, en) = catalog_maps();
        assert!(!pt.is_empty(), "catalogo pt-BR nao pode ser vazio");
        assert!(!en.is_empty(), "catalogo en nao pode ser vazio");

        for (key, val) in pt {
            assert!(
                !val.trim().is_empty(),
                "valor vazio em pt-BR para a chave '{key}'"
            );
            assert!(
                en.contains_key(key),
                "chave '{key}' existe em pt-BR.json mas falta em en.json"
            );
        }
        for (key, val) in en {
            assert!(
                !val.trim().is_empty(),
                "valor vazio em en para a chave '{key}'"
            );
            assert!(
                pt.contains_key(key),
                "chave '{key}' existe em en.json mas falta em pt-BR.json"
            );
        }
        assert_eq!(pt.len(), en.len());
    }

    #[test]
    fn language_detection_and_toggle_follow_rules_with_english_fallback() {
        assert_eq!(Lang::from_tag("pt-BR"), Lang::PtBr);
        assert_eq!(Lang::from_tag("pt_PT.UTF-8"), Lang::PtBr);
        assert_eq!(Lang::from_tag("en-US"), Lang::En);
        assert_eq!(Lang::from_tag("fr-FR"), Lang::En);
        assert_eq!(Lang::PtBr.toggle(), Lang::En);
        assert_eq!(Lang::En.toggle(), Lang::PtBr);
        assert_eq!(t(Lang::PtBr, "state_not_implemented"), "NÃO IMPLEMENTADO");
        assert_eq!(t(Lang::En, "state_not_implemented"), "NOT IMPLEMENTED");
    }
}
