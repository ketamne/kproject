//! Catalogo WFP v2 (escopado por aplicativo do projeto) e reconciliacao/diff dry-run.
//! Este modulo nunca abre a BFE nem instala objetos.
use crate::killswitch::{is_v2_filter_id, CATALOG_VERSION_V2};
use crate::Mode;
use serde::{Deserialize, Serialize};

pub const CATALOG_VERSION: u32 = CATALOG_VERSION_V2;

pub const PROVIDER_ID: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e11";
pub const SUBLAYER_ID: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e12";
pub const FILTER_CONNECT_V4: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e13";
pub const FILTER_CONNECT_V6: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e14";
pub const FILTER_RECV_V4: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e15";
pub const FILTER_RECV_V6: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e16";
pub const FILTER_VPN_CONNECT_V4: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e17";
pub const FILTER_VPN_CONNECT_V6: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e18";
pub const FILTER_TOR_CONNECT_V4: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e19";
pub const FILTER_TOR_CONNECT_V6: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e1a";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyObject {
    pub id: String,
    pub kind: String,
    pub family: String,
    pub layer: String,
    pub action: String,
    pub conditions: String,
    pub flags: String,
    pub name: String,
    pub why: String,
    pub limits: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCatalog {
    pub version: u32,
    pub mode: Mode,
    pub applies: bool,
    pub objects: Vec<PolicyObject>,
    pub reserved_exceptions: Vec<PolicyObject>,
    pub recovery: Vec<String>,
}

fn object(spec: [&str; 10]) -> PolicyObject {
    let [id, kind, family, layer, action, conditions, flags, name, why, limits] = spec;
    PolicyObject {
        id: id.into(),
        kind: kind.into(),
        family: family.into(),
        layer: layer.into(),
        action: action.into(),
        conditions: conditions.into(),
        flags: flags.into(),
        name: name.into(),
        why: why.into(),
        limits: limits.into(),
    }
}

fn infrastructure() -> Vec<PolicyObject> {
    vec![
        object([
            PROVIDER_ID,
            "provider",
            "none",
            "n/a",
            "none",
            "somente objetos Ketamin Project (catalogo v2)",
            "DYNAMIC",
            "Ketamin Project",
            "Identifica exclusivamente os objetos WFP criados pelo Ketamin Project para auditoria e remocao isolada.",
            "Nao bloqueia trafego por si so nem impede que outros provedores WFP instalem regras proprias.",
        ]),
        object([
            SUBLAYER_ID,
            "sublayer",
            "none",
            "n/a",
            "none",
            "peso proprio; restrita aos navegadores do projeto, sem remover subcamadas de terceiros",
            "DYNAMIC",
            "Ketamin Project containment",
            "Agrupa os filtros de bloqueio (peso baixo) e permissao por LUID/loopback (peso alto) dos navegadores do projeto.",
            "Um permit nesta subcamada nao anula um block em subcamada de outro firewall (arbitragem WFP).",
        ]),
        object([
            FILTER_CONNECT_V4,
            "filter",
            "ipv4",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            "block",
            "app_id dos navegadores do projeto em qualquer interface IPv4 (peso 1)",
            "DYNAMIC",
            "bloquear conexao IPv4 fora da VPN",
            "Bloqueia saida IPv4 dos navegadores do projeto quando nenhuma permissao de LUID da VPN ou loopback casar.",
            "Vale apenas para os executaveis filtrados do projeto; nao intercepta DNS via svchost do sistema (exige DoH).",
        ]),
        object([
            FILTER_CONNECT_V6,
            "filter",
            "ipv6",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "block",
            "app_id dos navegadores do projeto em qualquer interface IPv6 (peso 1)",
            "DYNAMIC",
            "bloquear conexao IPv6 fora da VPN",
            "Bloqueia saida IPv6 dos navegadores do projeto fora do tunel, evitando vazamento dual-stack quando a VPN so roteia IPv4.",
            "Vale apenas para os executaveis filtrados do projeto; conexoes de outros programas do Windows nao sao filtradas.",
        ]),
        object([
            FILTER_RECV_V4,
            "filter",
            "ipv4",
            "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            "block",
            "app_id dos navegadores do projeto: entrada IPv4 nao solicitada fora de loopback",
            "DYNAMIC",
            "bloquear aceite IPv4",
            "Impede que os navegadores filtrados aceitem conexoes de entrada IPv4 inesperadas fora de loopback.",
            "Nao substitui o firewall do sistema para outros servicos do Windows nem inspeciona pacotes ja estabelecidos.",
        ]),
        object([
            FILTER_RECV_V6,
            "filter",
            "ipv6",
            "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
            "block",
            "app_id dos navegadores do projeto: entrada IPv6 nao solicitada fora de loopback",
            "DYNAMIC",
            "bloquear aceite IPv6",
            "Impede que os navegadores filtrados aceitem conexoes de entrada IPv6 inesperadas fora de loopback.",
            "Nao cobre outros processos do Windows; na sessao dinamica, filtros somem se o servico encerrar abruptamente.",
        ]),
    ]
}

fn vpn_exceptions() -> Vec<PolicyObject> {
    vec![
        object([
            FILTER_VPN_CONNECT_V4,
            "filter",
            "ipv4",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            "permit",
            "app_id do navegador + interface_luid da VPN ou loopback IPv4 (peso 10)",
            "DYNAMIC",
            "permissao LUID VPN IPv4",
            "Autoriza o navegador filtrado a conectar em IPv4 exclusivamente pela interface LUID da VPN ou loopback.",
            "Se a interface cair, deixa de casar na hora; porem nao comprova criptografia do tunel nem protege DNS fora de DoH.",
        ]),
        object([
            FILTER_VPN_CONNECT_V6,
            "filter",
            "ipv6",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "permit",
            "app_id do navegador + interface_luid da VPN ou loopback IPv6 (peso 10)",
            "DYNAMIC",
            "permissao LUID VPN IPv6",
            "Autoriza o navegador filtrado a conectar em IPv6 exclusivamente pela interface LUID da VPN ou loopback.",
            "Depende da VPN suportar IPv6 no tunel; nao impede que o provedor da VPN observe o destino do trafego.",
        ]),
    ]
}

fn tor_exceptions() -> Vec<PolicyObject> {
    vec![
        object([
            FILTER_TOR_CONNECT_V4,
            "filter",
            "ipv4",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            "permit",
            "app_id tor.exe/transportes + interface_luid da VPN e loopback para firefox.exe IPv4 (peso 10)",
            "DYNAMIC",
            "permissao Tor sobre VPN IPv4",
            "Permite que tor.exe e transportes saiam apenas pelo LUID da VPN e que o firefox.exe do Tor fale com loopback.",
            "Nao valida sozinho a assinatura do pacote Tor nem prova que o circuito Tor completou o bootstrap.",
        ]),
        object([
            FILTER_TOR_CONNECT_V6,
            "filter",
            "ipv6",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "permit",
            "app_id tor.exe/transportes + interface_luid da VPN e loopback para firefox.exe IPv6 (peso 10)",
            "DYNAMIC",
            "permissao Tor sobre VPN IPv6",
            "Permite que tor.exe e transportes saiam em IPv6 apenas pelo LUID da VPN e loopback para firefox.exe.",
            "Nao elimina a janela residual de milissegundos caso o servico morra antes do Job Object fechar o processo.",
        ]),
    ]
}

/// Verifica se um GUID pertence ao catalogo v2 (objetos base, excecoes reservadas ou filtros por-app v2).
pub fn is_known_catalog_id(mode: Mode, id: &str) -> bool {
    let cat = catalog(mode);
    cat.objects
        .iter()
        .chain(cat.reserved_exceptions.iter())
        .any(|item| item.id == id)
        || is_v2_filter_id(id)
}

pub fn catalog_in(mode: Mode, lang: crate::i18n::Lang) -> PolicyCatalog {
    let reserved_exceptions = match mode {
        Mode::Tor => tor_exceptions(),
        Mode::Reduced | Mode::Strict => vpn_exceptions(),
    };
    let objects = infrastructure();
    let recovery_verb = match lang {
        crate::i18n::Lang::En => "remove only",
        crate::i18n::Lang::PtBr => "remover apenas",
    };
    let recovery = objects
        .iter()
        .rev()
        .chain(reserved_exceptions.iter().rev())
        .map(|item| format!("{recovery_verb} {} ({})", item.id, item.kind))
        .collect();
    PolicyCatalog {
        version: CATALOG_VERSION,
        mode,
        applies: false,
        objects,
        reserved_exceptions,
        recovery,
    }
}

pub fn catalog(mode: Mode) -> PolicyCatalog {
    catalog_in(mode, crate::i18n::Lang::detect_default())
}

/// One WFP object as reported by the local Base Filtering Engine. Read-only evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedObject {
    pub id: String,
    pub kind: String,
    pub detail: String,
}

/// Comparison between the catalog and what the BFE actually holds. Never produced by a mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpReconciliation {
    pub catalog_version: u32,
    pub expected: usize,
    pub present: Vec<String>,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub complete: bool,
    pub mutations_applied: bool,
    pub blockers: Vec<String>,
}

/// Compares observed BFE state against the catalog.
///
/// Presence is evidence that an object exists under our identifier, not evidence of containment:
/// a read-only query cannot prove what a filter does to traffic, and it cannot prove the object
/// was installed by us rather than by something else using the same key. `complete` therefore
/// describes the inventory only, and `applies` stays false everywhere.
pub fn reconcile(
    mode: Mode,
    observed: &[ObservedObject],
    unexpected: &[ObservedObject],
) -> WfpReconciliation {
    let catalog = catalog(mode);
    let present: Vec<String> = catalog
        .objects
        .iter()
        .filter(|item| observed.iter().any(|seen| seen.id == item.id))
        .map(|item| item.id.clone())
        .collect();
    let missing: Vec<String> = catalog
        .objects
        .iter()
        .filter(|item| !observed.iter().any(|seen| seen.id == item.id))
        .map(|item| item.id.clone())
        .collect();
    let alien: Vec<String> = unexpected
        .iter()
        .map(|item| format!("{} {} ({})", item.kind, item.id, item.detail))
        .collect();
    let mut blockers = vec![
        "consulta somente leitura: nenhum objeto WFP foi criado, alterado ou removido.".into(),
        "existir na BFE nao prova contencao; o teste de trafego real roda na VM.".into(),
        "excecao de transporte VPN/Tor continua reservada: nenhum permit sera instalado.".into(),
        "instalacao transacional, persistencia e comportamento apos reboot seguem nao implementados."
            .into(),
    ];
    if !missing.is_empty() {
        blockers.push(format!(
            "{} objetos do catalogo ausentes na BFE.",
            missing.len()
        ));
    }
    if !alien.is_empty() {
        blockers.push(format!(
            "{} objetos usam a nossa chave e nao estao no catalogo; revisar antes de qualquer mutacao.",
            alien.len()
        ));
    }
    WfpReconciliation {
        catalog_version: catalog.version,
        expected: catalog.objects.len(),
        complete: missing.is_empty() && alien.is_empty(),
        present,
        missing,
        unexpected: alien,
        mutations_applied: false,
        blockers,
    }
}

pub fn summarize(item: &PolicyObject) -> String {
    format!(
        "{} {} {} {} {}",
        item.kind, item.id, item.action, item.layer, item.conditions
    )
}

/// Diff against objects already owned by this provider. Empty installed set is the current product.
pub fn dry_run_in(mode: Mode, installed_ids: &[String], lang: crate::i18n::Lang) -> crate::Plan {
    let catalog = catalog_in(mode, lang);
    let intended: Vec<String> = catalog.objects.iter().map(summarize).collect();
    let missing: Vec<String> = catalog
        .objects
        .iter()
        .filter(|item| !installed_ids.iter().any(|id| id == &item.id))
        .map(|item| format!("faltando {}", item.id))
        .collect();
    let stale: Vec<String> = installed_ids
        .iter()
        .filter(|id| !is_known_catalog_id(mode, id))
        .map(|id| format!("objeto alheio ou obsoleto {id}"))
        .collect();
    let mut blockers = vec![
        "dry-run: nenhum objeto WFP sera instalado nesta versao.".into(),
        "excecao de transporte nao incluida: identidade VPN/Tor ainda nao verificada.".into(),
        "permit na subcamada propria nao supera filtros de terceiros (arbitragem WFP).".into(),
        "instalacao transacional e prova de persistencia/boot ainda nao implementadas.".into(),
        "servico ainda nao enumera a BFE para confirmar IDs reais.".into(),
    ];
    blockers.extend(stale);
    if !missing.is_empty() {
        blockers.push(format!(
            "BFE nao possui os {} objetos do catalogo.",
            missing.len()
        ));
    }
    match mode {
        Mode::Tor => blockers
            .push("modo Tor exige binario autenticado (M4) antes de qualquer permit.".into()),
        Mode::Reduced | Mode::Strict => blockers
            .push("modo atual exigiria excecao VPN minima; recusada sem endpoint/processo.".into()),
    }
    crate::Plan {
        mode,
        mutations: vec![],
        intended,
        recovery: catalog.recovery,
        blockers,
        catalog_version: catalog.version,
        applies: catalog.applies,
    }
}

pub fn dry_run(mode: Mode, installed_ids: &[String]) -> crate::Plan {
    dry_run_in(mode, installed_ids, crate::i18n::Lang::detect_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mode;

    #[test]
    fn catalog_is_deterministic_and_covers_both_families() {
        let first = catalog(Mode::Strict);
        let second = catalog(Mode::Strict);
        assert_eq!(first, second);
        assert!(!first.applies);
        assert!(first
            .objects
            .iter()
            .any(|o| o.family == "ipv4" && o.action == "block"));
        assert!(first
            .objects
            .iter()
            .any(|o| o.family == "ipv6" && o.action == "block"));
        assert!(first.objects.iter().all(|o| o.action != "permit"));
        assert!(first
            .reserved_exceptions
            .iter()
            .all(|o| o.action == "permit"));
    }

    #[test]
    fn tor_and_vpn_exceptions_stay_reserved() {
        let vpn = catalog(Mode::Reduced);
        let tor = catalog(Mode::Tor);
        assert!(vpn
            .reserved_exceptions
            .iter()
            .any(|o| o.id == FILTER_VPN_CONNECT_V4));
        assert!(tor
            .reserved_exceptions
            .iter()
            .any(|o| o.id == FILTER_TOR_CONNECT_V4));
        assert!(!vpn.objects.iter().any(|o| o.id == FILTER_VPN_CONNECT_V4));
        assert!(!tor.objects.iter().any(|o| o.id == FILTER_TOR_CONNECT_V4));
    }

    #[test]
    fn dry_run_never_emits_mutations() {
        for mode in [Mode::Reduced, Mode::Tor, Mode::Strict] {
            let plan = dry_run(mode, &[]);
            assert!(plan.mutations.is_empty());
            assert!(!plan.applies);
            assert_eq!(plan.intended.len(), 6);
            assert!(!plan.blockers.is_empty());
            let again = dry_run(mode, &[]);
            assert_eq!(plan, again);
        }
        let foreign = dry_run(
            Mode::Strict,
            &["ffffffff-ffff-ffff-ffff-ffffffffffff".into()],
        );
        assert!(foreign
            .blockers
            .iter()
            .any(|b| b.contains("alheio ou obsoleto")));
        assert!(foreign.mutations.is_empty());
    }

    fn seen(id: &str, kind: &str) -> ObservedObject {
        ObservedObject {
            id: id.into(),
            kind: kind.into(),
            detail: "persistente=true".into(),
        }
    }

    fn all_catalog_objects() -> Vec<ObservedObject> {
        catalog(Mode::Strict)
            .objects
            .iter()
            .map(|item| seen(&item.id, &item.kind))
            .collect()
    }

    #[test]
    fn empty_bfe_reports_every_catalog_object_as_missing() {
        let report = reconcile(Mode::Strict, &[], &[]);
        assert_eq!(report.expected, 6);
        assert!(report.present.is_empty());
        assert_eq!(report.missing.len(), 6);
        assert!(!report.complete);
        assert!(!report.mutations_applied);
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("ausentes na BFE")));
    }

    #[test]
    fn full_inventory_still_refuses_to_claim_protection() {
        let report = reconcile(Mode::Strict, &all_catalog_objects(), &[]);
        assert!(report.complete);
        assert_eq!(report.present.len(), 6);
        assert!(report.missing.is_empty());
        assert!(!report.mutations_applied);
        // Presence in the BFE is inventory, never proof of containment.
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("nao prova contencao")));
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("nenhum objeto WFP foi criado")));
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("nenhum permit sera instalado")));
    }

    #[test]
    fn objects_using_our_key_outside_the_catalog_block_completion() {
        let mut observed = all_catalog_objects();
        observed.pop();
        let intruder = vec![seen("7e9b4c12-0a61-4d3e-9f8b-21c4a7d05eff", "filter")];
        let report = reconcile(Mode::Strict, &observed, &intruder);
        assert!(!report.complete);
        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.unexpected.len(), 1);
        assert!(report.unexpected[0].contains("filter"));
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("nao estao no catalogo")));
    }

    #[test]
    fn reconciliation_is_deterministic_and_never_mutates() {
        for mode in [Mode::Reduced, Mode::Tor, Mode::Strict] {
            let first = reconcile(mode, &all_catalog_objects(), &[]);
            let second = reconcile(mode, &all_catalog_objects(), &[]);
            assert_eq!(first, second);
            assert!(!first.mutations_applied);
        }
    }

    #[test]
    fn catalog_v2_carries_rationale_and_limits_for_every_rule_and_recognizes_v2_ids() {
        for mode in [Mode::Reduced, Mode::Tor, Mode::Strict] {
            let cat = catalog(mode);
            assert_eq!(cat.version, 2);
            for obj in cat.objects.iter().chain(cat.reserved_exceptions.iter()) {
                assert!(!obj.why.is_empty(), "why vazio em {}", obj.id);
                assert!(!obj.limits.is_empty(), "limits vazio em {}", obj.id);
                let text = format!("{} {}", obj.why, obj.limits).to_lowercase();
                assert!(!text.contains("100%"));
                assert!(!text.contains("seguro"));
                assert!(is_known_catalog_id(mode, &obj.id));
            }
            assert!(is_known_catalog_id(
                mode,
                "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06004"
            ));
            assert!(!is_known_catalog_id(
                mode,
                "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05eff"
            ));
        }
    }
}
