//! Thread unica dona do `Service`. O backend WFP real guarda um HANDLE da BFE (nao e `Send`), entao
//! o `Service` nunca atravessa threads: ele e construido DENTRO da thread de trabalho, e a IPC e
//! os eventos de rede falam com ela por mensagens. Sem `unsafe`, sem `Mutex`.
use crate::{
    probe::VpnProbe,
    service::{ClientIdentity, Service},
};
use ketamin_core::i18n::Lang;
use ketamin_protocol::{Payload, Request, Response, VERSION};
use ketamin_windows::wfp_backend::WfpBackend;
use std::{
    sync::mpsc,
    thread::{self, JoinHandle},
};

enum Job {
    Request(Request, mpsc::Sender<Response>),
    AuthorizedRequest {
        owner_sid: String,
        client: Option<ClientIdentity>,
        request: Request,
        lang: Lang,
        reply: mpsc::Sender<Response>,
    },
    NetworkChanged,
    Shutdown,
}

#[derive(Clone)]
pub struct ServiceHandle {
    jobs: mpsc::Sender<Job>,
}

impl ServiceHandle {
    /// Envia o pedido e espera a resposta. Se a thread morreu, responde com recusa (nunca com sucesso).
    pub fn request(&self, request: Request) -> Response {
        let id = request.id;
        let unavailable = || Response {
            version: VERSION,
            id,
            payload: Payload::Rejected("servico interno indisponivel".into()),
        };
        let (reply, receiver) = mpsc::channel();
        if self.jobs.send(Job::Request(request, reply)).is_err() {
            return unavailable();
        }
        receiver.recv().unwrap_or_else(|_| unavailable())
    }

    /// Envia o pedido validando a autorizacao da Portaria por comando e por identidade do cliente.
    pub fn request_authorized(
        &self,
        owner_sid: &str,
        client: Option<ClientIdentity>,
        request: Request,
        lang: Lang,
    ) -> Response {
        let id = request.id;
        let unavailable = || Response {
            version: VERSION,
            id,
            payload: Payload::Rejected("servico interno indisponivel".into()),
        };
        let (reply, receiver) = mpsc::channel();
        if self
            .jobs
            .send(Job::AuthorizedRequest {
                owner_sid: owner_sid.to_string(),
                client,
                request,
                lang,
                reply,
            })
            .is_err()
        {
            return unavailable();
        }
        receiver.recv().unwrap_or_else(|_| unavailable())
    }

    /// Notifica mudanca de rede (o chamador ja fez o debounce).
    pub fn network_changed(&self) {
        let _ = self.jobs.send(Job::NetworkChanged);
    }

    pub fn shutdown(&self) {
        let _ = self.jobs.send(Job::Shutdown);
    }
}

/// Sobe a thread, constroi o servico nela, roda a limpeza de orfaos e atende os pedidos.
pub fn spawn<B, P, F>(build: F) -> (ServiceHandle, JoinHandle<()>)
where
    B: WfpBackend + 'static,
    P: VpnProbe + 'static,
    F: FnOnce() -> Service<B, P> + Send + 'static,
{
    let (jobs, inbox) = mpsc::channel();
    let join = thread::spawn(move || {
        let mut service = build();
        service.startup();
        while let Ok(job) = inbox.recv() {
            match job {
                Job::Request(request, reply) => {
                    let _ = reply.send(service.dispatch(request));
                }
                Job::AuthorizedRequest {
                    owner_sid,
                    client,
                    request,
                    lang,
                    reply,
                } => {
                    let _ = reply.send(service.dispatch_authorized(
                        &owner_sid,
                        client.as_ref(),
                        request,
                        lang,
                    ));
                }
                Job::NetworkChanged => service.on_network_change(),
                Job::Shutdown => break,
            }
        }
    });
    (ServiceHandle { jobs }, join)
}
