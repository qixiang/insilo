use std::{io::Write as _, os::unix::process::CommandExt, sync::Arc};

use insilo_proxy::{
    ca::CaConfig,
    dns::{DnsFilter, serve_on_socket},
    proxy::serve_on_listener,
    secret::SecretVault,
    zone::ZoneClassifier,
};
use insilo_sandbox::{
    landlock::{apply as landlock_apply, LandlockConfig},
    seccomp::{apply as seccomp_apply, SeccompConfig, SeccompProfile},
};
use tempfile::NamedTempFile;
use tracing::info;

use crate::{cli::RunArgs, config::Config};

pub fn run(args: RunArgs) -> i32 {
    match run_inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("insilo: {e}");
            1
        }
    }
}

fn run_inner(args: RunArgs) -> anyhow::Result<i32> {
    let cfg = Config::load(args.config.as_ref())?;

    let (program, rest) = args
        .cmd
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no command specified"))?;

    // ── Pre-fork: everything here runs single-threaded ──────────────────────

    // Ephemeral CA — written to a tempfile so the child can find it via SSL_CERT_FILE.
    let ca = CaConfig::generate()?;
    let mut ca_file = NamedTempFile::new()?;
    ca_file.write_all(ca.ca_cert_der.as_ref())?;
    ca_file.flush()?;
    let ca_path = ca_file.path().to_path_buf();

    let vault = Arc::new(SecretVault::from_config(&cfg.secrets));

    let classifier = ZoneClassifier::new(
        cfg.network.allow_hosts.clone(),
        cfg.network.zone2_enabled,
    );

    // Bind proxy (TCP) and DNS (UDP) sockets now so we know their ports before fork.
    // The sockets are set non-blocking so tokio can adopt them after the fork.
    let proxy_std = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.set_nonblocking(true)?;
        l
    };
    let proxy_addr = proxy_std.local_addr()?;

    let dns_std = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
        s.set_nonblocking(true)?;
        s
    };
    let dns_addr = dns_std.local_addr()?;

    info!(
        proxy = %proxy_addr,
        dns   = %dns_addr,
        workspace = %cfg.sandbox.workspace.display(),
        seccomp = cfg.security.seccomp,
        zone2   = cfg.network.zone2_enabled,
        "starting sandbox"
    );

    // ── Build child Command ─────────────────────────────────────────────────

    let mut cmd = std::process::Command::new(program);
    cmd.args(rest);

    // Proxy env vars — everything the child sends goes through the proxy.
    let proxy_url = format!("http://{proxy_addr}");
    cmd.env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url);

    // CA cert — tools that verify TLS need to trust our ephemeral CA.
    cmd.env("SSL_CERT_FILE", &ca_path)
        .env("NODE_EXTRA_CA_CERTS", &ca_path)
        .env("REQUESTS_CA_BUNDLE", &ca_path); // Python requests

    // Secret placeholders — child never sees the real values.
    for (name, placeholder) in vault.child_env() {
        cmd.env(name, placeholder);
    }

    let workspace = cfg.sandbox.workspace.clone();
    let seccomp_enabled = cfg.security.seccomp;

    // SAFETY: pre_exec runs in the child after fork(), before exec().
    // The process is single-threaded at this point — safe for Landlock + seccomp.
    unsafe {
        cmd.pre_exec(move || {
            let ll_cfg = LandlockConfig::new(&workspace);
            landlock_apply(&ll_cfg)
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            if seccomp_enabled {
                let sc_cfg = SeccompConfig { profile: SeccompProfile::Strict };
                seccomp_apply(&sc_cfg)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            }
            Ok(())
        });
    }

    // ── Fork ────────────────────────────────────────────────────────────────
    // spawn() performs the fork.  The tokio runtime must NOT be running yet.
    let child = cmd.spawn()?;

    // ── Post-fork: start tokio runtime in the parent ────────────────────────
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let exit_code = rt.block_on(async move {
        // Convert std sockets → tokio now that we're inside the runtime.
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_std)?;
        let dns_socket = tokio::net::UdpSocket::from_std(dns_std)?;

        // Start proxy and DNS background tasks.
        serve_on_listener(proxy_listener, classifier.clone(), vault);
        serve_on_socket(dns_socket, DnsFilter::new(classifier));

        // Wait for the child process without blocking the async runtime.
        let mut child = child;
        let status = tokio::task::spawn_blocking(move || child.wait()).await??;
        Ok::<i32, anyhow::Error>(status.code().unwrap_or(1))
    })?;

    // ca_file drops here — deletes the tempfile after the child has exited.
    drop(ca_file);

    Ok(exit_code)
}
