//! Open a standalone C++ backup without creating journals or replaying a WAL.
use super::Result;
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

pub(super) fn immutable(path: &Path) -> Result<Connection> {
    let path = path.canonicalize()?;
    for ext in ["-wal", "-journal"] {
        let mut name = path.clone().into_os_string();
        name.push(ext);
        if Path::new(&name).try_exists()? && std::fs::metadata(name)?.len() != 0 {
            return Err("SQLite journal present: use a clean standalone backup".into());
        }
    }
    // immutable avoids creating wal/shm or recovery files at the source.
    let mut name = path.to_str().ok_or("backup path must be UTF-8")?.to_owned();
    if cfg!(windows) {
        name = name
            .strip_prefix(r"\\?\")
            .unwrap_or(&name)
            .replace('\\', "/");
        if name.as_bytes().get(1) != Some(&b':') {
            return Err("use a local backup file".into());
        }
        name.insert(0, '/');
    }
    let uri = format!(
        "file:{}?mode=ro&immutable=1",
        name.replace('%', "%25")
            .replace('?', "%3f")
            .replace('#', "%23")
    );
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
    Ok(db)
}
