pub mod error;
pub mod exec;
pub mod redact;

pub use error::ExecError;
pub use exec::{run, run_redacted, run_unredacted};
pub use redact::{
    MIN_BASE64_MIDDLE_LEN, MIN_REDACTABLE_LEN, MIN_SECRET_LEN_FOR_VARIANTS, RedactingReader,
    Redactor, redact_bytes,
};
