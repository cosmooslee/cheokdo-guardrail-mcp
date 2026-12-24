//! One PostgreSQL session per worker. No automatic retries on uncertainty.
use crate::{
    input,
    pq::{Connection, Error},
    proof::Keys,
    Engine, MAX_BATCH, MAX_REQUEST_BYTES,
};
use std::ffi::{c_char, CStr, CString};
use std::fs::File;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SETUP: &str = "SELECT (
    set_config('search_path','pg_catalog',false)='pg_catalog' AND
    set_config('client_min_messages','warning',false)='warning' AND
    set_config('synchronous_commit','on',false)='on' AND
    set_config('default_transaction_isolation','read committed',false)='read committed' AND
    set_config('statement_timeout','15s',false)='15s' AND
    set_config('lock_timeout','5s',false)='5s' AND
    set_config('idle_in_transaction_session_timeout','20s',false)='20s' AND
    set_config('plan_cache_mode','force_generic_plan',false)='force_generic_plan' AND
    current_setting('server_version_num')::int >= 160000 AND
    current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND
    NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off')";

// Verify the actual socket after the control connection authenticated the catalog.
const BIND: &str = r#"SELECT (
    $1=(SELECT installation_id || ':' || system_identifier || ':' || d.oid
        FROM nomos_pg.escrow_installation, pg_control_system(), pg_database d
        WHERE d.datname=current_database()) AND
    string_agg(b.ledger_id,',' ORDER BY b.ledger_id COLLATE "C")=$2 AND
    bool_and(p.issuer=$3 AND p.provider=$4 AND p.revision=1 AND s.site=$1
              AND (NOT s.sync_required OR $5::boolean)))
    FROM nomos_pg.frame_books b JOIN nomos_pg.escrow_slots s USING (ledger_id)
    JOIN nomos_pg.policy p USING (ledger_id) WHERE b.scope=$6"#;

pub struct Session {
    engine: Engine,
    db: Connection,
    scope: String,
    keys: Keys,
    rng: File,
    inline: bool,
    poisoned: bool,
}

impl Session {
    fn open(
        engine: &Engine,
        dsn: &CStr,
        site: &str,
        scope: &str,
        keys: Keys,
        sync: bool,
        inline: bool,
    ) -> Result<Self, Error> {
        let mut db = Connection::open(dsn)?;
        let ids = engine
            .ledgers
            .keys()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>()
            .join(",");
        let (issuer, provider) = (keys.issuer(), keys.provider());
        let args = [
            site,
            &ids,
            &issuer,
            &provider,
            if sync { "t" } else { "f" },
            scope,
        ]
        .map(Some);
        if db.query(SETUP, &[])? != "t" || db.query(BIND, &args)? != "t" {
            return Err(Error::Denied);
        }
        // Non-HA test mode cannot override a grant requiring replication.
        let scope_arg = if sync {
            if db.query("SELECT nomos_pg.require_sync($1)", &[Some(scope)])? != scope {
                return Err(Error::Sync);
            }
            "nomos_pg.require_sync($1)"
        } else {
            "$1"
        };
        for (name, rest) in [
            ("claim", "$2,$3,$4,$5,$6"),
            ("record", "$2,$3,$4,$5,$6,$7"),
            ("finish", "$2,$3,$4,$5,$6,$7"),
        ] {
            db.prepare(
                name,
                &format!("SELECT nomos_pg.frame_{name}({scope_arg},{rest})"),
            )?;
        }
        Ok(Self {
            engine: engine.clone(),
            db,
            keys,
            scope: scope.to_owned(),
            inline,
            rng: File::open("/dev/urandom").map_err(|_| Error::Unknown)?,
            poisoned: false,
        })
    }

    fn execute(&mut self, raw: &str, out: &mut Reply, budget: Duration) -> Result<i32, Error> {
        let start = Instant::now();
        let until = start + budget;
        let (plan, positions) = self.engine.plan_mapped(raw).ok_or(Error::Denied)?;
        let mut random = [0; 15];
        self.rng
            .read_exact(&mut random)
            .map_err(|_| Error::Unknown)?;
        let mut id = [0; 30];
        for (pair, b) in id.as_chunks_mut::<2>().0.iter_mut().zip(random) {
            let alphabet = b"0123456789abcdef";
            pair[0] = alphabet[usize::from(b >> 4)];
            pair[1] = alphabet[usize::from(b & 15)];
        }
        let fid = std::str::from_utf8(&id).map_err(|_| Error::Unknown)?;
        let ts = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Unknown)?
                .as_secs(),
        )
        .map_err(|_| Error::Unknown)?;
        let scope = self.scope.as_str();
        let sig = self
            .keys
            .claim(scope, fid, ts, &plan, self.inline)
            .ok_or(Error::Unknown)?;
        let receipt = || {
            self.keys
                .ticket(scope, fid, ts, &plan, self.inline, &sig)
                .ok_or(Error::Unknown)
        };
        // Encode each field once. The first five parameters are identical
        // for all three commits and stay pinned for the whole exchange.
        let text = |s: &str| CString::new(s).map_err(|_| Error::Unknown);
        let fields = [
            text(scope)?,
            text(fid)?,
            text(&ts.to_string())?,
            text(&plan)?,
            text(&sig)?,
        ];
        let mut args = [None; 7];
        for (slot, field) in args.iter_mut().zip(&fields) {
            *slot = Some(field.as_c_str());
        }
        let payment = if self.inline {
            Some(text(&receipt()?)?)
        } else {
            None
        };
        args[5] = payment.as_deref();
        let ready = Instant::now();
        let claim = self.db.execute(c"claim", &args[..6], until)?;
        let claimed = Instant::now();
        if claim != if self.inline { "COMMITTED" } else { "CLAIMED" } {
            return Err(Error::Unknown);
        }
        let mut status = 1;
        let mut recorded = claimed;
        if !self.inline {
            // No ticket until the claim's synchronous commit has been confirmed.
            let proof = text(&receipt()?)?;
            args[5] = Some(c"COMMITTED");
            args[6] = Some(&proof);
            // Once the hold is durable, later failures are never denials.
            let unresolved = |err| match err {
                Error::Deadline => Error::Deadline,
                _ => Error::Unknown,
            };
            let winner = self
                .db
                .execute(c"record", &args, until)
                .map_err(unresolved)?;
            recorded = Instant::now();
            match winner.as_str() {
                "t" => {
                    if self
                        .db
                        .execute(c"finish", &args, until)
                        .map_err(unresolved)?
                        != "COMMITTED"
                    {
                        return Err(Error::Unknown);
                    }
                }
                // A recovery worker may have won. Verify and settle the
                // stored result independently in the control path.
                "f" => status = 2,
                _ => return Err(Error::Unknown),
            }
        }
        let end = if self.inline {
            recorded
        } else {
            Instant::now()
        };
        out.timings = [
            ready - start,
            claimed - ready,
            recorded - claimed,
            end - recorded,
        ]
        .map(|d| d.as_nanos() as u64);
        out.id = id;
        out.count = positions.len() as u8;
        out.positions[..positions.len()].copy_from_slice(&positions);
        Ok(status)
    }
}

#[repr(C)]
pub struct Reply {
    timings: [u64; 4],
    id: [u8; 30],
    count: u8,
    positions: [u8; MAX_BATCH],
}

/// # Safety
/// Pass a live nomos_new handle, three NUL-terminated readable strings
/// and two readable 32-byte seeds for the duration of this call. Close
/// any non-null result exactly once using nomos_session_close.
#[no_mangle]
pub unsafe extern "C" fn nomos_session_open(
    engine: *const Engine,
    dsn: *const c_char,
    site: *const c_char,
    scope: *const c_char,
    issuer: *const [u8; 32],
    provider: *const [u8; 32],
    sync: u8,
    inline: u8,
) -> *mut Session {
    if engine.is_null()
        || dsn.is_null()
        || site.is_null()
        || scope.is_null()
        || issuer.is_null()
        || provider.is_null()
        || sync > 1
        || inline > 1
    {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        // SAFETY: all arguments are live and borrowed only for initialization.
        let (engine, dsn, site, scope, keys) = unsafe {
            (
                &*engine,
                CStr::from_ptr(dsn),
                CStr::from_ptr(site),
                CStr::from_ptr(scope),
                Keys::new(&*issuer, &*provider)?,
            )
        };
        let session = Session::open(
            engine,
            dsn,
            site.to_str().ok()?,
            scope.to_str().ok()?,
            keys,
            sync == 1,
            inline == 1,
        )
        .ok()?;
        Some(Box::into_raw(Box::new(session)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// Caller exclusively owns a live session and an initialized, writable
/// Reply, both disjoint from each other and the immutable input of len bytes.
/// All three must stay valid until return. Read the reply only on 1 or 2.
#[no_mangle]
pub unsafe extern "C" fn nomos_dispatch(
    session: *mut Session,
    data: *const u8,
    len: usize,
    out: *mut Reply,
) -> i32 {
    // SAFETY: the bounded entry point has the same pointer contract.
    match unsafe { nomos_dispatch_timed(session, data, len, out, 15_000) } {
        -4 => -3, // Preserve the original ABI for all uncertain outcomes.
        code => code,
    }
}

/// Use one monotonic budget for planning, signing and all database waits.
/// A deadline returns -4. Like -3, this requires audit and a new session.
/// An expired client wait cannot establish a server rollback.
///
/// # Safety
/// The same exclusive session and buffer requirements as nomos_dispatch apply.
#[no_mangle]
pub unsafe extern "C" fn nomos_dispatch_timed(
    session: *mut Session,
    data: *const u8,
    len: usize,
    out: *mut Reply,
    timeout_ms: u32,
) -> i32 {
    if session.is_null() || out.is_null() || !(1..=60_000).contains(&timeout_ms) {
        return -1;
    }
    // SAFETY: the owner serializes dispatch and close.
    let session = unsafe { &mut *session };
    if session.poisoned {
        return -3;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees valid, disjoint buffers.
        let raw = unsafe { input(data, len, MAX_REQUEST_BYTES) }.ok_or(Error::Denied)?;
        session.execute(
            raw,
            unsafe { &mut *out },
            Duration::from_millis(timeout_ms.into()),
        )
    }));
    match result {
        Ok(Ok(code)) => code,
        Ok(Err(Error::Denied)) => -1,
        Ok(Err(Error::Sync)) => -2,
        Ok(Err(Error::Deadline)) => {
            session.poisoned = true;
            -4
        }
        _ => {
            session.poisoned = true;
            -3
        }
    }
}

/// # Safety
/// The handle must be null or the caller's exclusive, unreleased session.
/// Do not race this call with dispatch. Never reuse a closed session.
#[no_mangle]
pub unsafe extern "C" fn nomos_session_close(session: *mut Session) {
    if !session.is_null() {
        // SAFETY: the caller transfers exclusive ownership back to Rust.
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(session) }));
    }
}
