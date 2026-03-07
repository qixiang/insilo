use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("landlock: {0}")]
    Landlock(String),
    #[error("seccomp: {0}")]
    Seccomp(String),
    #[error("namespace: {0}")]
    Namespace(String),
    #[error("vm: {0}")]
    Vm(String),
}
