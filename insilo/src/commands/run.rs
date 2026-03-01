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
    namespace::{enter_user_net_ns, sync_signal, sync_wait, write_uid_gid_maps, SyncPipe},
    netns::NetnsSetup,
    seccomp::{apply as seccomp_apply, SeccompConfig, SeccompProfile},
};
use tempfile::NamedTempFile;
use tracing::{info, warn};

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

    let namespace_enabled = cfg.security.network_namespace;

    // Bind proxy (TCP) and DNS (UDP) sockets now so we know their ports before fork.
    // Network namespace: bind on 0.0.0.0 so the proxy is reachable from the child namespace
    // via the veth host IP (10.9.0.1).  Default mode: bind on loopback only.
    let bind_host = if namespace_enabled { "0.0.0.0" } else { "127.0.0.1" };

    let proxy_std = {
        let l = std::net::TcpListener::bind(format!("{bind_host}:0"))?;
        l.set_nonblocking(true)?;
        l
    };
    let proxy_port = proxy_std.local_addr()?.port();

    let dns_std = {
        let s = std::net::UdpSocket::bind(format!("{bind_host}:0"))?;
        s.set_nonblocking(true)?;
        s
    };
    let dns_port = dns_std.local_addr()?.port();

    // Network namespace plumbing: sync pipe + network namespace config.
    // The SyncPipe is split so child_read moves into pre_exec and parent_write
    // stays in the parent for post-fork signalling.
    let (netns, parent_write, child_read) = if namespace_enabled {
        let ns = NetnsSetup::new(proxy_port, dns_port);
        let pipe = SyncPipe::new()?;
        (Some(ns), Some(pipe.parent_write), Some(pipe.child_read))
    } else {
        (None, None, None)
    };

    // Proxy URL exposed to the child.
    // Network namespace: child reaches the proxy via the veth host IP.
    // Default: proxy is on the same loopback address.
    let proxy_url = if let Some(ref ns) = netns {
        format!("http://{}:{proxy_port}", ns.host_ip)
    } else {
        format!("http://127.0.0.1:{proxy_port}")
    };

    info!(
        proxy_port,
        dns_port,
        workspace = %cfg.sandbox.workspace.display(),
        seccomp   = cfg.security.seccomp,
        zone2     = cfg.network.zone2_enabled,
        namespace = namespace_enabled,
        "starting sandbox"
    );

    // ── Build child Command ─────────────────────────────────────────────────

    let mut cmd = std::process::Command::new(program);
    cmd.args(rest);

    // Proxy env vars — everything the child sends goes through the proxy.
    cmd.env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url);

    // CA cert — tools that verify TLS need to trust our ephemeral CA.
    cmd.env("SSL_CERT_FILE", &ca_path)
        .env("NODE_EXTRA_CA_CERTS", &ca_path)
        .env("REQUESTS_CA_BUNDLE", &ca_path);

    // Secret placeholders — child never sees the real values.
    for (name, placeholder) in vault.child_env() {
        cmd.env(name, placeholder);
    }

    let workspace = cfg.sandbox.workspace.clone();
    let seccomp_enabled = cfg.security.seccomp;
    let netns_for_child = netns.clone(); // moved into pre_exec

    // SAFETY: pre_exec runs in the child after fork(), before exec().
    // The process is single-threaded at this point — safe for namespace
    // unshare, Landlock, and seccomp.
    unsafe {
        cmd.pre_exec(move || {
            // Enter isolated user+network namespace, wait for the
            // parent to write uid/gid maps and configure the veth pair, then
            // set up the child-side networking and nftables DNAT.
            if let (Some(ns), Some(ref cr)) = (netns_for_child.as_ref(), child_read.as_ref()) {
                enter_user_net_ns()
                    .map_err(|e| std::io::Error::other(e.to_string()))?;

                sync_wait(cr)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;

                ns.setup_child_side()
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            }

            // Landlock filesystem isolation.
            let ll_cfg = LandlockConfig::new(&workspace);
            landlock_apply(&ll_cfg)
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            // Seccomp syscall filter (applied last — most restrictive).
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
    let child_pid = child.id();

    // ── Post-fork parent: network namespace setup ─────────────────────────────
    // The child is blocked in sync_wait() inside pre_exec.  We write uid/gid
    // maps (so the child becomes root in its namespace), set up the veth pair,
    // then signal the child to proceed.
    if let Some(ref ns) = netns {
        // Write uid/gid maps — must happen before the child can use its namespace.
        if let Err(e) = write_uid_gid_maps(child_pid) {
            warn!("uid/gid map write failed: {e}");
        }

        // Create veth pair + configure host end (requires CAP_NET_ADMIN).
        if let Err(e) = ns.setup_parent_side(child_pid) {
            warn!(
                "veth setup failed — falling back to proxy-only mode (HTTP_PROXY only): {e}\n\
                 Tip: grant CAP_NET_ADMIN via: sudo setcap cap_net_admin+ep <insilo-binary>"
            );
        }

        // Unblock the child regardless of whether veth succeeded.
        // If veth failed, the child's setup_child_side() will also fail,
        // causing it to exit with a non-zero code.
        if let Some(ref pw) = parent_write {
            sync_signal(pw).map_err(|e| anyhow::anyhow!("sync signal failed: {e}"))?;
        }
    }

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

    // Network namespace cleanup: remove the host-side veth interface.
    if let Some(ref ns) = netns {
        ns.teardown_parent_side();
    }

    // ca_file drops here — deletes the tempfile after the child has exited.
    drop(ca_file);

    Ok(exit_code)
}
