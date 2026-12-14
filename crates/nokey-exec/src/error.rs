use thiserror::Error;

/// Errors returned when executing commands with secret injection or output redaction.
#[derive(Debug, Error)]
pub enum ExecError {
    /// No command name was provided.
    #[error("command cannot be empty")]
    EmptyCommand,

    /// Spawning the child process (directly or under a PTY) failed.
    #[error("{0}")]
    StartFailed(String),

    /// Creating a stdout or stderr pipe for the child process failed.
    #[error("failed to create stdout/stderr pipe: {0}")]
    PipeFailed(String),

    /// Waiting on or collecting status from the running child process failed.
    #[error("command execution failed: {0}")]
    ExecutionFailed(String),

    /// Underlying I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
