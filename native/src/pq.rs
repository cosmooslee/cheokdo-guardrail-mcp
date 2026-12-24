//! A single libpq session with bounded waits for live dispatch. Each statement is an independent commit.
//! No retries, reconnects or libpq error text cross this boundary.
use std::ffi::{c_char, c_int, c_short, c_void, CStr, CString};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

type Conn = c_void;
type Row = c_void;
type Receiver = unsafe extern "C" fn(*mut c_void, *const Row);
const CONNECTION_OK: c_int = 0;
const PQTRANS_IDLE: c_int = 0;
const PGRES_COMMAND_OK: c_int = 1;
const PGRES_TUPLES_OK: c_int = 2;
const PGRES_FATAL_ERROR: c_int = 7;

// Darwin resolves the dylib install name from the local libpq installation.
// Keep the versioned Linux runtime usable without development symlinks.
#[cfg_attr(target_os = "macos", link(name = "pq"))]
#[cfg_attr(
    not(target_os = "macos"),
    link(name = "libpq.so.5", kind = "dylib", modifiers = "+verbatim")
)]
extern "C" {
    fn PQconnectdb(dsn: *const c_char) -> *mut Conn;
    fn PQfinish(conn: *mut Conn);
    fn PQstatus(conn: *const Conn) -> c_int;
    fn PQtransactionStatus(conn: *const Conn) -> c_int;
    fn PQsetNoticeReceiver(
        conn: *mut Conn,
        receiver: Receiver,
        ctx: *mut c_void,
    ) -> Option<Receiver>;
    fn PQexecParams(
        conn: *mut Conn,
        sql: *const c_char,
        n: c_int,
        types: *const u32,
        values: *const *const c_char,
        lengths: *const c_int,
        formats: *const c_int,
        binary: c_int,
    ) -> *mut Row;
    fn PQprepare(
        conn: *mut Conn,
        name: *const c_char,
        sql: *const c_char,
        n: c_int,
        types: *const u32,
    ) -> *mut Row;
    fn PQsetnonblocking(conn: *mut Conn, enable: c_int) -> c_int;
    fn PQsocket(conn: *const Conn) -> c_int;
    fn PQconsumeInput(conn: *mut Conn) -> c_int;
    fn PQflush(conn: *mut Conn) -> c_int;
    fn PQisBusy(conn: *mut Conn) -> c_int;
    fn PQgetResult(conn: *mut Conn) -> *mut Row;
    fn PQsendQueryPrepared(
        conn: *mut Conn,
        name: *const c_char,
        n: c_int,
        values: *const *const c_char,
        lengths: *const c_int,
        formats: *const c_int,
        binary: c_int,
    ) -> c_int;
    fn PQclear(row: *mut Row);
    fn PQresultStatus(row: *const Row) -> c_int;
    fn PQresultErrorField(row: *const Row, field: c_int) -> *const c_char;
    fn PQntuples(row: *const Row) -> c_int;
    fn PQnfields(row: *const Row) -> c_int;
    fn PQgetisnull(row: *const Row, tuple: c_int, field: c_int) -> c_int;
    fn PQgetvalue(row: *const Row, tuple: c_int, field: c_int) -> *const c_char;
    fn PQgetlength(row: *const Row, tuple: c_int, field: c_int) -> c_int;
}

// poll(2). A socket can be readable while the client still
// has output buffered, e.g. when the server is delivering notices.
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

// nfds_t remains 32 bits on 64-bit Darwin.
#[cfg(target_os = "macos")]
type Nfds = std::ffi::c_uint;
#[cfg(not(target_os = "macos"))]
type Nfds = std::ffi::c_ulong;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: Nfds, timeout_ms: c_int) -> c_int;
}

const READ: c_short = 1;
const WRITE: c_short = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Denied,
    Sync,
    Deadline,
    Unknown,
}

fn classify(code: &[u8]) -> Error {
    match code {
        b"N0010" | b"23505" => Error::Denied,
        b"55000" => Error::Sync,
        _ => Error::Unknown,
    }
}

// Synchronous replication cancellation can look like a successful SELECT with
// a WARNING. Never accept a missing or localized-only severity as a clean ACK.
unsafe extern "C" fn notice(ctx: *mut c_void, row: *const Row) {
    // SAFETY: libpq lends this PGresult for the callback. The shared flag stays
    // alive at a stable address through PQfinish. The receiver never unwinds.
    unsafe {
        let level = PQresultErrorField(row, b'V'.into());
        if level.is_null()
            || !matches!(
                CStr::from_ptr(level).to_bytes(),
                b"DEBUG" | b"INFO" | b"NOTICE" | b"LOG"
            )
        {
            (*ctx.cast::<AtomicBool>()).store(true, Ordering::Relaxed);
        }
    }
}

struct Reply(NonNull<Row>);

impl Drop for Reply {
    fn drop(&mut self) {
        // SAFETY: each non-null PGresult from a blocking call has one owner.
        unsafe { PQclear(self.0.as_ptr()) }
    }
}

impl Reply {
    fn read(&self, preparing: bool) -> Result<String, Error> {
        let row = self.0.as_ptr();
        // SAFETY: row lives through the copy. Never index a missing or null
        // field. The request explicitly selects libpq text format.
        unsafe {
            match PQresultStatus(row) {
                PGRES_COMMAND_OK if preparing => Ok(String::new()),
                PGRES_TUPLES_OK
                    if !preparing
                        && PQntuples(row) == 1
                        && PQnfields(row) == 1
                        && PQgetisnull(row, 0, 0) == 0 =>
                {
                    let s = CStr::from_ptr(PQgetvalue(row, 0, 0));
                    if s.to_bytes().len() != PQgetlength(row, 0, 0) as usize {
                        return Err(Error::Unknown);
                    }
                    s.to_str().map(str::to_owned).map_err(|_| Error::Unknown)
                }
                PGRES_FATAL_ERROR => {
                    let code = PQresultErrorField(row, b'C'.into());
                    if code.is_null() {
                        return Err(Error::Unknown);
                    }
                    Err(classify(CStr::from_ptr(code).to_bytes()))
                }
                _ => Err(Error::Unknown),
            }
        }
    }
}

pub(crate) struct Connection {
    handle: NonNull<Conn>,
    poisoned: Arc<AtomicBool>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: no live replies escape run(). The callback context is
        // released by Rust only after PQfinish has completed.
        unsafe { PQfinish(self.handle.as_ptr()) }
    }
}

fn text(s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::Unknown)
}

impl Connection {
    pub(crate) fn open(dsn: &CStr) -> Result<Self, Error> {
        // SAFETY: libpq consumes the NUL-terminated DSN synchronously.
        let handle = NonNull::new(unsafe { PQconnectdb(dsn.as_ptr()) }).ok_or(Error::Unknown)?;
        let conn = Self {
            handle,
            poisoned: Arc::new(AtomicBool::new(false)),
        };
        // SAFETY: the non-null handle belongs to conn even upon startup failure.
        unsafe {
            PQsetNoticeReceiver(
                handle.as_ptr(),
                notice,
                Arc::as_ptr(&conn.poisoned).cast_mut().cast(),
            );
        }
        // SAFETY: initialization is exclusive. PQexecParams and PQprepare
        // still block during setup. Only prepared dispatch uses the async API.
        if !conn.ready() || unsafe { PQsetnonblocking(handle.as_ptr(), 1) } != 0 {
            return Err(Error::Unknown);
        }
        Ok(conn)
    }

    fn ready(&self) -> bool {
        let conn = self.handle.as_ptr();
        // SAFETY: each access is on a live session with no concurrent operations.
        !self.poisoned.load(Ordering::Relaxed)
            && unsafe {
                PQstatus(conn) == CONNECTION_OK && PQtransactionStatus(conn) == PQTRANS_IDLE
            }
    }

    pub(crate) fn query(&mut self, sql: &str, params: &[Option<&str>]) -> Result<String, Error> {
        self.run(sql, params, None)
    }

    pub(crate) fn prepare(&mut self, name: &str, sql: &str) -> Result<(), Error> {
        self.run(name, &[], Some(sql)).map(drop)
    }

    /// Send one prepared statement and drain all results up to ReadyForQuery.
    /// A row alone cannot prove synchronous commit. Never pipeline the next phase.
    pub(crate) fn execute(
        &mut self,
        name: &CStr,
        params: &[Option<&CStr>],
        until: Instant,
    ) -> Result<String, Error> {
        let result = self.exchange(name, params, until);
        if matches!(result, Err(Error::Deadline | Error::Unknown)) {
            self.poisoned.store(true, Ordering::Relaxed);
        }
        result
    }

    fn exchange(
        &mut self,
        name: &CStr,
        params: &[Option<&CStr>],
        until: Instant,
    ) -> Result<String, Error> {
        if !self.ready() || params.len() > 7 {
            return Err(Error::Unknown);
        }
        let conn = self.handle.as_ptr();
        let mut values = [ptr::null(); 7];
        for (slot, arg) in values.iter_mut().zip(params) {
            *slot = arg.map_or(ptr::null(), CStr::as_ptr);
        }
        if Instant::now() >= until {
            return Err(Error::Deadline);
        }
        // SAFETY: each text argument and the pointer array stay live for
        // the send. libpq copies the bytes before the function returns.
        if unsafe {
            PQsendQueryPrepared(
                conn,
                name.as_ptr(),
                params.len() as c_int,
                values.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
            )
        } != 1
        {
            return Err(Error::Unknown);
        }
        let mut row = None;
        loop {
            if Instant::now() >= until {
                return Err(Error::Deadline);
            }
            // SAFETY: this session owns the PGconn exclusively throughout
            // the exchange. PQgetResult only runs when a result is ready.
            unsafe {
                let sending = match PQflush(conn) {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Unknown),
                };
                if !sending && PQisBusy(conn) == 0 {
                    match NonNull::new(PQgetResult(conn)).map(Reply) {
                        Some(reply) if row.is_none() => row = Some(reply),
                        None if Instant::now() >= until => return Err(Error::Deadline),
                        None if self.ready() => return row.ok_or(Error::Unknown)?.read(false),
                        _ => return Err(Error::Unknown),
                    }
                    continue;
                }
                let mut fd = PollFd {
                    fd: PQsocket(conn),
                    events: if sending { READ | WRITE } else { READ },
                    revents: 0,
                };
                if fd.fd < 0 {
                    return Err(Error::Unknown);
                }
                let ms = until
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(c_int::MAX as u128);
                // poll borrows precisely one writable pollfd and retains no pointer.
                let ready = poll(&mut fd, 1, ms as c_int);
                if ready < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                if ready == 0 {
                    return Err(Error::Deadline);
                }
                if ready < 0 || fd.revents & !fd.events != 0 {
                    return Err(Error::Unknown);
                }
                if fd.revents & READ != 0 && PQconsumeInput(conn) != 1 {
                    return Err(Error::Unknown);
                }
            }
        }
    }

    fn run(
        &mut self,
        cmd: &str,
        params: &[Option<&str>],
        prepare: Option<&str>,
    ) -> Result<String, Error> {
        if !self.ready() || params.len() > 64 {
            return Err(Error::Unknown);
        }
        let conn = self.handle.as_ptr();
        let cmd = text(cmd)?;
        let args = params
            .iter()
            .map(|p| p.map(text).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        let values = args
            .iter()
            .map(|arg| arg.as_ref().map_or(ptr::null(), |s| s.as_ptr()))
            .collect::<Vec<_>>();
        let n = values.len() as c_int;
        // SAFETY: the arrays and every C string live through the blocking call.
        // Null argument pointers are SQL NULL. Null format arrays select text.
        let raw = unsafe {
            if let Some(sql) = prepare {
                PQprepare(conn, cmd.as_ptr(), text(sql)?.as_ptr(), 0, ptr::null())
            } else {
                PQexecParams(
                    conn,
                    cmd.as_ptr(),
                    n,
                    ptr::null(),
                    values.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            }
        };
        let reply = NonNull::new(raw).map(Reply);
        let result = match reply {
            Some(row) if self.ready() => row.read(prepare.is_some()),
            _ => Err(Error::Unknown),
        };
        if result == Err(Error::Unknown) {
            self.poisoned.store(true, Ordering::Relaxed);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_denials_are_classified() {
        assert_eq!(classify(b"N0010"), Error::Denied);
        assert_eq!(classify(b"23505"), Error::Denied);
        assert_eq!(classify(b"55000"), Error::Sync);
        assert_eq!(classify(b"57014"), Error::Unknown);
        assert_eq!(classify(b"08006"), Error::Unknown);
        assert_eq!(text("a\0b"), Err(Error::Unknown));
    }

    #[test]
    fn bounded_wait_discards_a_late_ack() {
        let Ok(dsn) = std::env::var("NOMOS_TEST_DSN") else {
            return;
        };
        let mut db = Connection::open(&text(&dsn).unwrap()).unwrap();
        db.prepare("slow", "SELECT 1 FROM pg_sleep(0.1)").unwrap();
        assert_eq!(
            db.execute(
                c"slow",
                &[],
                Instant::now() + std::time::Duration::from_millis(10)
            ),
            Err(Error::Deadline)
        );
        assert_eq!(db.query("SELECT 1", &[]), Err(Error::Unknown));
    }

    #[test]
    fn autocommit_status_and_warning_fence() {
        let Ok(dsn) = std::env::var("NOMOS_TEST_DSN") else {
            return;
        };
        let dsn = text(&dsn).unwrap();
        let mut db = Connection::open(&dsn).unwrap();
        db.prepare("echo", "SELECT COALESCE($1::text, $2::text)")
            .unwrap();
        assert_eq!(
            db.execute(
                c"echo",
                &[None, Some(c"a'b")],
                Instant::now() + std::time::Duration::from_secs(2)
            )
            .unwrap(),
            "a'b"
        );
        db.prepare("warn", "SELECT pg_advisory_unlock(11)").unwrap();
        // A fresh backend owns no advisory locks. The server returns false
        // and WARNING together, which must invalidate this session.
        assert_eq!(
            db.execute(
                c"warn",
                &[],
                Instant::now() + std::time::Duration::from_secs(2)
            ),
            Err(Error::Unknown)
        );
        assert_eq!(db.query("SELECT 1", &[]), Err(Error::Unknown));
        for sql in [
            "SELECT NULL",
            "SELECT 1,2",
            "SELECT 1 UNION ALL SELECT 2",
            "BEGIN",
        ] {
            let mut db = Connection::open(&dsn).unwrap();
            assert_eq!(db.query(sql, &[]), Err(Error::Unknown));
        }
    }
}
