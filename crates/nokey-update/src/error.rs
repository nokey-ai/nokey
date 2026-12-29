use thiserror::Error;

/// Errors returned by self-update operations.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// HTTP request or status failure.
    #[error("{0}")]
    Http(String),

    /// JSON response parsing failure.
    #[error("{0}")]
    Json(String),

    /// Release metadata is incomplete or missing an expected asset.
    #[error("{0}")]
    InvalidRelease(String),

    /// Archive could not be opened, read, or lacked the expected binary.
    #[error("{0}")]
    Archive(String),

    /// Downloaded archive SHA-256 digest did not match `checksums.txt`.
    #[error("checksum mismatch for {0}")]
    ChecksumMismatch(String),

    /// `checksums.txt` did not contain an entry for the target archive.
    #[error("checksums.txt has no entry for {0}")]
    MissingChecksum(String),

    /// Version string is not a strict `MAJOR.MINOR.PATCH` release version.
    #[error("not a release version: {0:?}")]
    InvalidVersion(String),

    /// Filesystem I/O or binary replacement failure.
    #[error("{0}")]
    Replace(String),

    /// GitHub build provenance could not be verified for the archive.
    #[error("could not verify release build provenance: {0}")]
    Provenance(String),

    /// The downloaded binary's code signature does not meet the requirement.
    #[error("downloaded binary is not signed by nokey's release identity: {0}")]
    Signature(String),
}
