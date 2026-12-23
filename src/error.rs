use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("request body exceeds inspection limit of {limit} bytes")]
    BodyTooLarge { limit: usize },

    #[error("error reading request body: {0}")]
    Body(String),

    #[error("invalid upstream uri: {0}")]
    Uri(String),

    #[error("upstream request failed: {0}")]
    Upstream(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}
