//! Errors that say where they are without losing their kind: a limit stays a limit.

use forensic_rs::prelude::*;

/// `error` with `name`, a part of the file (a stream, an entry), as its path. A limit error has no
/// text of its own to put the name in.
pub(crate) fn in_part(error: ForensicError, name: &str) -> ForensicError {
    error.with_path(FPathBuf::from(name))
}

/// `error` with the path of its file. A part named by [in_part] is kept: `with_path` alone would
/// replace it.
pub(crate) fn in_file(error: ForensicError, path: &FPathBuf) -> ForensicError {
    if error.path().is_none() {
        return error.with_path(path.clone());
    }
    ForensicError::Contextualized {
        inner: Box::new(error),
        path: Some(Box::new(path.clone())),
        offset: None,
    }
}
