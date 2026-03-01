use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("hyper: {0}")]
    Hyper(String),
    #[error("zone violation: {0}")]
    ZoneViolation(String),
}
