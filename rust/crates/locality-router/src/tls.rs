// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Per-hop TLS policies and the transport used by `MySQL` and HTTP.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use control_proto::{snapshot::SnapshotStore, v1::TlsPolicy};
use proxy_io::tls::{self, PrefixedIo};
use rustls::{ClientConfig, ServerConfig, pki_types::UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Prevalidated TLS contexts. Each hop is independent and plaintext by default.
#[derive(Debug, Default, Clone)]
pub struct TlsConfig {
    pub(crate) frontend: Option<Arc<ServerConfig>>,
    pub(crate) require_secure_transport: bool,
    pub(crate) backend: Option<Arc<ClientConfig>>,
    follow_client: bool,
    pub(crate) cluster: Option<Arc<ClientConfig>>,
}

impl TlsConfig {
    /// Resolve once after the frontend handshake. The caller supplies the
    /// actual transport state, independent of the client's capability flags.
    pub(crate) fn backend_for(&self, frontend_tls: bool) -> Option<Arc<ClientConfig>> {
        if self.follow_client && !frontend_tls {
            None
        } else {
            self.backend.clone()
        }
    }
}

#[derive(Default)]
pub(crate) struct TlsArgs {
    pub frontend: TlsPolicy,
    pub require_secure_transport: bool,
    pub backend: TlsPolicy,
    pub(crate) backend_mode: Option<String>,
    pub cluster: TlsPolicy,
}

impl TlsArgs {
    pub fn build(self) -> io::Result<TlsConfig> {
        let store = SnapshotStore::new([]).map_err(io::Error::other)?;
        let now = UnixTime::now();
        let frontend = store
            .prepare_server_tls("frontend", &self.frontend, now)
            .map_err(io::Error::other)?;
        if self.require_secure_transport && frontend.is_none() {
            return Err(io::Error::other(
                "--require-secure-transport needs --frontend-tls-cert and --frontend-tls-key",
            ));
        }
        let follow_client = match (
            self.backend_mode.as_deref(),
            !self.backend.ca_path.is_empty(),
        ) {
            (None, _) | (Some("disabled"), false) | (Some("required"), true) => false,
            (Some("disabled"), true) => {
                return Err(io::Error::other(
                    "--backend-tls-mode disabled conflicts with --backend-tls-ca",
                ));
            }
            (Some("required" | "follow-client"), false) => {
                return Err(io::Error::other(
                    "--backend-tls-mode required or follow-client needs --backend-tls-ca",
                ));
            }
            (Some("follow-client"), true) => {
                if frontend.is_none() {
                    return Err(io::Error::other(
                        "--backend-tls-mode follow-client needs --frontend-tls-cert and --frontend-tls-key",
                    ));
                }
                true
            }
            _ => {
                return Err(io::Error::other(
                    "--backend-tls-mode must be disabled, required or follow-client",
                ));
            }
        };
        let outbound = |name: &str, policy: &TlsPolicy| {
            if policy.ca_path.is_empty() {
                if !policy.certificate_path.is_empty() || !policy.private_key_path.is_empty() {
                    return Err(io::Error::other(format!(
                        "{name} TLS requires --{name}-tls-ca"
                    )));
                }
                return Ok(None);
            }
            let material = store
                .prepare_client_tls(name, policy, now)
                .map_err(io::Error::other)?;
            tls::build_backend_config(&material)
                .map(Some)
                .map_err(io::Error::other)
        };
        Ok(TlsConfig {
            frontend,
            require_secure_transport: self.require_secure_transport
                || !self.frontend.ca_path.is_empty(),
            backend: outbound("backend", &self.backend)?,
            follow_client,
            cluster: outbound("cluster", &self.cluster)?,
        })
    }
}

/// One transport per connection. Keep the common plaintext case inline.
pub(crate) enum Stream {
    Plain(TcpStream),
    Secure(Box<TlsStream<PrefixedIo<TcpStream>>>),
}

impl Stream {
    pub async fn accept(
        socket: TcpStream,
        prefetched: Vec<u8>,
        config: &Arc<ServerConfig>,
    ) -> io::Result<Self> {
        let accepted =
            tls::accept_frontend(socket, prefetched, Arc::clone(config), HANDSHAKE_TIMEOUT, 0)
                .await
                .map_err(io::Error::other)?;
        Ok(Self::Secure(Box::new(accepted.stream.into())))
    }

    pub async fn connect(
        socket: TcpStream,
        addr: &str,
        config: &Arc<ClientConfig>,
    ) -> io::Result<Self> {
        let (host, _) = addr
            .rsplit_once(':')
            .ok_or_else(|| io::Error::other("missing port"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let connected = tls::connect_backend(
            PrefixedIo::new(socket, Vec::new()),
            host,
            Arc::clone(config),
            HANDSHAKE_TIMEOUT,
            0,
        )
        .await
        .map_err(|e| io::Error::other(format!("TLS to {addr}: {e}")))?;
        Ok(Self::Secure(Box::new(connected.stream.into())))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Secure(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Secure(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Secure(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Secure(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) fn test_config(san: &str, mutual: bool) -> io::Result<TlsConfig> {
    test_config_with_mode(san, mutual, None)
}

#[cfg(test)]
pub(crate) fn test_config_with_mode(
    san: &str,
    mutual: bool,
    mode: Option<&str>,
) -> io::Result<TlsConfig> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let ca_key = KeyPair::generate().map_err(io::Error::other)?;
    let mut params = CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).map_err(io::Error::other)?;
    let issuer = Issuer::new(params, ca_key);
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let leaf = CertificateParams::new([san.to_owned()])
        .and_then(|params| params.signed_by(&key, &issuer))
        .map_err(io::Error::other)?;
    let dir = std::env::temp_dir().join(format!(
        "locality-router-tls-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let result = (|| {
        let write = |name, value| {
            let path = dir.join(name);
            fs::write(&path, value)?;
            Ok::<_, io::Error>(path.display().to_string())
        };
        let cert = write("cert.pem", leaf.pem())?;
        let key = write("key.pem", key.serialize_pem())?;
        let ca = write("ca.pem", ca.pem())?;
        let mut args = vec![
            "--pd",
            "p:1",
            "--tidb-status",
            "t:2",
            "--frontend-tls-cert",
            &cert,
            "--frontend-tls-key",
            &key,
            "--backend-tls-ca",
            &ca,
            "--cluster-tls-ca",
            &ca,
        ];
        if let Some(mode) = mode {
            args.extend(["--backend-tls-mode", mode]);
        }
        if mutual {
            args.extend([
                "--frontend-tls-ca",
                &ca,
                "--backend-tls-cert",
                &cert,
                "--backend-tls-key",
                &key,
                "--cluster-tls-cert",
                &cert,
                "--cluster-tls-key",
                &key,
            ]);
        }
        crate::parse_options(args.into_iter().map(str::to_owned))
            .map(|opts| opts.session.tls)
            .map_err(io::Error::other)
    })();
    fs::remove_dir_all(dir)?;
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn backend_modes_and_legacy_defaults() -> std::io::Result<()> {
        for extra in ["", "--backend-tls-mode disabled"] {
            let args = format!("--pd p:1 --tidb-status t:2 {extra}");
            let tls = crate::parse_options(args.split_whitespace().map(str::to_owned))
                .map_err(std::io::Error::other)?
                .session
                .tls;
            assert!(tls.backend_for(false).is_none());
            assert!(tls.backend_for(true).is_none());
        }
        for mode in [None, Some("required"), Some("follow-client")] {
            let tls = super::test_config_with_mode("127.0.0.1", false, mode)?;
            assert_eq!(
                tls.backend_for(false).is_some(),
                mode != Some("follow-client")
            );
            assert!(tls.backend_for(true).is_some());
        }
        Ok(())
    }

    #[test]
    fn incomplete_tls_settings_fail_before_listening() {
        for flags in [
            "--require-secure-transport",
            "--frontend-tls-key key",
            "--frontend-tls-ca ca",
            "--backend-tls-mode unknown",
            "--backend-tls-mode required",
            "--backend-tls-mode follow-client",
            "--backend-tls-mode follow-client --backend-tls-ca ca",
            "--backend-tls-mode disabled --backend-tls-ca ca",
            "--backend-tls-cert cert --backend-tls-key key",
            "--cluster-tls-cert cert --cluster-tls-key key",
            "--cluster-tls-ca not-a-ca",
        ] {
            let args = format!("--pd p:1 --tidb-status t:2 {flags}");
            assert!(
                crate::parse_options(args.split_whitespace().map(str::to_owned)).is_err(),
                "{flags}"
            );
        }
    }
}
