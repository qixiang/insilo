/// libkrun microVM isolation.
///
/// Replaces namespace-based isolation with a hardware-virtualised boundary
/// using KVM (Linux) or HVF (macOS).  The guest runs a minimal Linux kernel
/// from `libkrunfw` with the workspace mounted via virtiofs.
///
/// # Architecture
///
/// ```text
/// insilo run
///   ├── fork()
///   │   ├── child: configure libkrun context → krun_start_enter()
///   │   │          (process becomes the VMM, runs agent inside microVM)
///   │   │          (workspace mounted via virtiofs at /workspace)
///   │   │          (network via TSI — transparent socket impersonation)
///   │   └── parent: runs insilo-proxy + insilo-gate (unchanged)
///   │               waits for child exit
///   └── exit with child's exit code
/// ```
///
/// # Network model
///
/// TSI intercepts socket syscalls inside the VM and proxies them through
/// the VMM process on the host.  Combined with `HTTP_PROXY` / `HTTPS_PROXY`
/// env vars, all HTTP(S) traffic from the agent flows through the insilo proxy.
///
/// For stronger enforcement (catch non-HTTP traffic), the child process can
/// also enter a network namespace before calling `krun_start_enter()`, so
/// the VMM itself is network-isolated and nftables DNAT forces everything
/// through the proxy.
use crate::error::SandboxError;

/// Configuration for a libkrun microVM.
#[derive(Clone, Debug)]
pub struct VmConfig {
    /// Host directory to use as the VM's root filesystem.
    ///
    /// Must contain at least `/bin/sh` (or the exec binary).
    /// Typically `/` (the host root) or a minimal rootfs.
    pub root_path: std::path::PathBuf,

    /// Host directory mounted as `/workspace` inside the VM via virtiofs.
    pub workspace: std::path::PathBuf,

    /// Number of virtual CPUs (1–16).
    pub vcpus: u32,

    /// RAM in MiB.
    pub ram_mib: u32,

    /// Command to execute inside the VM.
    pub exec_path: String,

    /// Arguments for the command.
    pub args: Vec<String>,

    /// Environment variables to set inside the VM.
    pub env: Vec<(String, String)>,

    /// Working directory inside the VM.
    pub workdir: String,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            root_path: std::path::PathBuf::from("/"),
            workspace: std::path::PathBuf::new(),
            vcpus: 2,
            ram_mib: 512,
            exec_path: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_string(),
        }
    }
}

/// Start a microVM using libkrun.
///
/// **This function does not return on success** — it calls `krun_start_enter()`
/// which replaces the current process with the VMM.  The process exits with
/// the guest workload's exit code.
///
/// # Errors
///
/// Returns `SandboxError::Vm` if libkrun context creation or configuration fails.
#[cfg(feature = "vm")]
pub fn enter_vm(cfg: &VmConfig) -> Result<std::convert::Infallible, SandboxError> {
    use std::ffi::CString;

    // Safety: all krun_* calls are FFI to libkrun's C API.
    // They operate on an opaque context ID and are safe to call sequentially
    // from a single thread before krun_start_enter().
    unsafe {
        // Create VM context.
        let ctx = krun_sys::krun_create_ctx() as u32;

        // Configure vCPUs and RAM.
        let ret = krun_sys::krun_set_vm_config(ctx, cfg.vcpus as u8, cfg.ram_mib);
        if ret < 0 {
            return Err(SandboxError::Vm(format!(
                "krun_set_vm_config failed: {ret}"
            )));
        }

        // Set root filesystem (virtiofs from host path).
        let root = path_to_cstring(&cfg.root_path)?;
        let ret = krun_sys::krun_set_root(ctx, root.as_ptr());
        if ret < 0 {
            return Err(SandboxError::Vm(format!("krun_set_root failed: {ret}")));
        }

        // Mount workspace via virtiofs.
        let ws_tag = CString::new("workspace").unwrap();
        let ws_path = path_to_cstring(&cfg.workspace)?;
        let ret = krun_sys::krun_add_virtiofs(ctx, ws_tag.as_ptr(), ws_path.as_ptr());
        if ret < 0 {
            return Err(SandboxError::Vm(format!(
                "krun_add_virtiofs (workspace) failed: {ret}"
            )));
        }

        // Set working directory inside VM.
        let workdir = CString::new(cfg.workdir.as_str())
            .map_err(|e| SandboxError::Vm(format!("invalid workdir: {e}")))?;
        let ret = krun_sys::krun_set_workdir(ctx, workdir.as_ptr());
        if ret < 0 {
            return Err(SandboxError::Vm(format!("krun_set_workdir failed: {ret}")));
        }

        // Build argv (exec_path + args) as null-terminated C string array.
        let exec =
            CString::new(cfg.exec_path.as_str()).map_err(|e| SandboxError::Vm(e.to_string()))?;

        let c_args: Vec<CString> = cfg
            .args
            .iter()
            .map(|a| CString::new(a.as_str()).map_err(|e| SandboxError::Vm(e.to_string())))
            .collect::<Result<_, _>>()?;

        let mut argv_ptrs: Vec<*const libc::c_char> = Vec::with_capacity(c_args.len() + 1);
        for a in &c_args {
            argv_ptrs.push(a.as_ptr());
        }
        argv_ptrs.push(std::ptr::null());

        // Build envp as null-terminated C string array.
        let c_envs: Vec<CString> = cfg
            .env
            .iter()
            .map(|(k, v)| {
                CString::new(format!("{k}={v}")).map_err(|e| SandboxError::Vm(e.to_string()))
            })
            .collect::<Result<_, _>>()?;

        let mut envp_ptrs: Vec<*const libc::c_char> = Vec::with_capacity(c_envs.len() + 1);
        for e in &c_envs {
            envp_ptrs.push(e.as_ptr());
        }
        envp_ptrs.push(std::ptr::null());

        let ret =
            krun_sys::krun_set_exec(ctx, exec.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        if ret < 0 {
            return Err(SandboxError::Vm(format!("krun_set_exec failed: {ret}")));
        }

        // Enter the VM — this replaces the process and never returns on success.
        let ret = krun_sys::krun_start_enter(ctx);
        // If we get here, it failed.
        Err(SandboxError::Vm(format!("krun_start_enter failed: {ret}")))
    }
}

/// Stub when the `vm` feature is not enabled.
#[cfg(not(feature = "vm"))]
pub fn enter_vm(_cfg: &VmConfig) -> Result<std::convert::Infallible, SandboxError> {
    Err(SandboxError::Vm(
        "insilo was compiled without libkrun support (enable the 'vm' cargo feature)".into(),
    ))
}

/// Check whether the system supports libkrun VMs.
///
/// Returns a list of (check_name, passed, detail) tuples.
pub fn check_vm_support() -> Vec<(&'static str, bool, String)> {
    let mut checks = Vec::new();

    // /dev/kvm must exist and be accessible.
    let kvm_exists = std::path::Path::new("/dev/kvm").exists();
    let kvm_accessible = std::fs::File::open("/dev/kvm").is_ok();
    checks.push((
        "/dev/kvm",
        kvm_exists && kvm_accessible,
        if !kvm_exists {
            "/dev/kvm not found — KVM not available".into()
        } else if !kvm_accessible {
            "/dev/kvm exists but not accessible — check permissions (add user to kvm group)".into()
        } else {
            "KVM available".into()
        },
    ));

    // Check if libkrun.so is loadable.
    #[cfg(feature = "vm")]
    {
        // If we compiled with krun-sys, the library linked successfully.
        checks.push(("libkrun", true, "linked at compile time".into()));
    }
    #[cfg(not(feature = "vm"))]
    {
        // Try to find libkrun.so on the system.
        let found = std::process::Command::new("ldconfig")
            .args(["-p"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("libkrun"))
            .unwrap_or(false);
        checks.push((
            "libkrun",
            found,
            if found {
                "libkrun.so found (rebuild insilo with --features vm to enable)".into()
            } else {
                "libkrun.so not found — install libkrun and libkrunfw".into()
            },
        ));
    }

    // Compiled with vm feature?
    checks.push((
        "vm feature",
        cfg!(feature = "vm"),
        if cfg!(feature = "vm") {
            "enabled".into()
        } else {
            "disabled — rebuild with: cargo build --features vm".into()
        },
    ));

    checks
}

#[cfg(feature = "vm")]
fn path_to_cstring(p: &std::path::Path) -> Result<std::ffi::CString, SandboxError> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes())
        .map_err(|e| SandboxError::Vm(format!("path contains null byte: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_config_default() {
        let cfg = VmConfig::default();
        assert_eq!(cfg.vcpus, 2);
        assert_eq!(cfg.ram_mib, 512);
        assert_eq!(cfg.workdir, "/workspace");
    }

    #[test]
    fn check_vm_support_returns_results() {
        let checks = check_vm_support();
        assert!(!checks.is_empty());
        // At minimum we check /dev/kvm, libkrun, vm feature.
        assert!(checks.len() >= 3);
    }

    #[test]
    #[cfg(not(feature = "vm"))]
    fn enter_vm_without_feature_returns_error() {
        let cfg = VmConfig::default();
        let err = enter_vm(&cfg).unwrap_err();
        assert!(err.to_string().contains("compiled without libkrun"));
    }
}
