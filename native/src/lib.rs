//! P2-F escrow planning and execution. All durable state belongs to the database.
//! P2-G adds a persistent connection for a trusted service. See direct.rs.
#![deny(unsafe_op_in_unsafe_fn)]

mod direct;
mod pq;
mod proof;

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt::Write;
use std::panic::catch_unwind;
use std::sync::Arc;
use std::{ptr, slice, str};

const MAX_LEDGERS: usize = 64;
const MAX_ORDERS: usize = 1_000_000;
const MAX_BATCH: usize = 128;
const MAX_AMOUNT: u64 = 1_000_000_000_000_000;
const MAX_CATALOG_BYTES: usize = (32 + 3 * 128 + 16 + 5) * MAX_ORDERS;
const MAX_REQUEST_BYTES: usize = (32 + 2 * 128 + 3) * MAX_BATCH;
// 64 groups with headers, separators and brackets, plus 128 six-digit indexes.
const MAX_PLAN_BYTES: usize = 2 + 64 * MAX_LEDGERS + 7 * MAX_BATCH;

struct Order {
    principal: Box<str>,
    amount: u64,
    index: u32,
}

type Books = BTreeMap<Box<str>, BTreeMap<Box<str>, Order>>;

/// Opaque immutable policy snapshot. Sharing a live handle between readers is safe.
#[derive(Clone)]
pub struct Engine {
    ledgers: Arc<Books>,
}

#[derive(Default)]
struct Group {
    total: u64,
    indexes: Vec<u32>,
    callers: Vec<usize>,
}

fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}

fn fields<const N: usize>(line: &str) -> Option<[&str; N]> {
    let mut parts = line.split('|');
    let mut row = [""; N];
    for value in &mut row {
        *value = parts.next()?;
    }
    parts.next().is_none().then_some(row)
}

impl Engine {
    fn compile(catalog: &str) -> Option<Self> {
        let mut ledgers = Books::new();
        for (n, line) in catalog.strip_suffix('\n')?.split('\n').enumerate() {
            let [ledger, job, principal, carrier, cost] = fields(line)?;
            if n >= MAX_ORDERS
                || ledger.len() != 32
                || !ledger
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                || !id(job)
                || !id(principal)
                || !id(carrier)
                || cost.len() > 16
                || cost.starts_with('0')
                || !cost.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let amount: u64 = cost.parse().ok()?;
            if !(1..=MAX_AMOUNT).contains(&amount) {
                return None;
            }
            let order = Order {
                principal: principal.into(),
                amount,
                index: 0,
            };
            let orders = ledgers.entry(ledger.into()).or_default();
            if orders.insert(job.into(), order).is_some() || ledgers.len() > MAX_LEDGERS {
                return None;
            }
        }
        // Rust byte order for validated ASCII matches PostgreSQL COLLATE "C".
        for orders in ledgers.values_mut() {
            for (i, order) in orders.values_mut().enumerate() {
                order.index = u32::try_from(i).ok()?;
            }
        }
        Some(Engine {
            ledgers: Arc::new(ledgers),
        })
    }

    fn plan(&self, requests: &str) -> Option<String> {
        self.plan_mapped(requests).map(|(body, _)| body)
    }

    fn plan_mapped(&self, requests: &str) -> Option<(String, Vec<u8>)> {
        let mut positions = Vec::with_capacity(MAX_BATCH);
        // Ordered keys establish one policy lock order across concurrent batches.
        let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
        for (n, line) in requests.strip_suffix('\n')?.split('\n').enumerate() {
            if n >= MAX_BATCH {
                return None;
            }
            let [ledger, principal, job] = fields(line)?;
            // Equality against the validated catalog also excludes malformed IDs.
            let order = self.ledgers.get(ledger)?.get(job)?;
            if principal != order.principal.as_ref() {
                return None;
            }
            let group = groups.entry(ledger).or_default();
            if group.indexes.contains(&order.index) {
                return None;
            }
            group.total = group.total.checked_add(order.amount)?;
            group.indexes.push(order.index);
            group.callers.push(n);
            positions.push(0);
        }
        // No user-supplied text reaches JSON other than a validated hex ledger ID.
        let mut output = String::with_capacity(groups.len() * 64 + MAX_BATCH * 7 + 2);
        output.push('[');
        let mut ordinal = 0u8;
        for (i, (ledger, group)) in groups.into_iter().enumerate() {
            if i > 0 {
                output.push(',');
            }
            write!(output, "[\"{}\",{},[", ledger, group.total).ok()?;
            for (j, index) in group.indexes.into_iter().enumerate() {
                if j > 0 {
                    output.push(',');
                }
                positions[group.callers[j]] = ordinal;
                ordinal += 1;
                write!(output, "{index}").ok()?;
            }
            output.push_str("]]");
        }
        output.push(']');
        (output.len() <= MAX_PLAN_BYTES).then_some((output, positions))
    }
}

/// Read only caller-owned bytes for the duration of a single ABI call.
///
/// # Safety
/// A non-null pointer must refer to at least `len` initialized bytes, readable
/// as a single allocation and immutable for the entire lifetime of the result.
unsafe fn input<'a>(data: *const u8, len: usize, limit: usize) -> Option<&'a str> {
    if data.is_null() || len == 0 || len > limit {
        return None;
    }
    // SAFETY: the caller guarantees valid memory. Both limits fit in isize.
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    str::from_utf8(bytes).ok()
}

/// Compile a catalog into an owned snapshot. Returns null on rejection.
///
/// # Safety
/// `data` must be null or point to `len` readable, initialized bytes in a
/// single allocation that stays immutable until this function returns.
/// A returned non-null handle must be released exactly once with nomos_free.
#[no_mangle]
pub unsafe extern "C" fn nomos_new(data: *const u8, len: usize) -> *mut Engine {
    catch_unwind(|| {
        // SAFETY: the input is borrowed only while this call is in progress.
        let rows = unsafe { input(data, len, MAX_CATALOG_BYTES) }?;
        Some(Box::into_raw(Box::new(Engine::compile(rows)?)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Plan all requests or none. Positive return values are the exact output length.
/// Negative values leave the output unchanged. See README.md for error codes.
///
/// # Safety
/// `engine` must be null or a live handle from nomos_new. For non-null buffers,
/// `data` must point to `len` initialized bytes as for nomos_new, and `out` must
/// point to `cap` exclusively writable bytes disjoint from the engine and input.
/// Every allocation must remain valid for the entire call.
#[no_mangle]
pub unsafe extern "C" fn nomos_plan(
    engine: *const Engine,
    data: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> isize {
    if engine.is_null() || out.is_null() {
        return -1;
    }
    catch_unwind(|| {
        // SAFETY: the caller pins the immutable handle and input until return.
        let engine = unsafe { &*engine };
        let requests = unsafe { input(data, len, MAX_REQUEST_BYTES) }?;
        let plan = engine.plan(requests)?;
        if cap < plan.len() {
            return Some(-2);
        }
        // SAFETY: the fresh string is bounded by cap and disjoint from out.
        unsafe { ptr::copy_nonoverlapping(plan.as_ptr(), out, plan.len()) };
        Some(plan.len() as isize)
    })
    .map(|n| n.unwrap_or(-1))
    .unwrap_or(-3)
}

/// Synchronous storage adapter. The plan is borrowed only during each call.
pub type Callback = unsafe extern "C" fn(*mut c_void, u8, *const u8, usize) -> i32;

#[repr(u8)]
#[derive(Clone, Copy)]
enum Action {
    Claim = 1,
    Issue = 2,
    Finish = 3,
    Reconcile = 4,
    Atomic = 5,
}

const CONFIRMED: i32 = 1;
const CONFLICT: i32 = 2;
const REJECTED: i32 = 3;
const ABORT: i32 = -2;

// Only the issuer can report a competing ticket. Only reconciliation can
// establish a permanent refusal. No response ever causes a replay.
fn drive(atomic: bool, mut send: impl FnMut(Action) -> i32) -> i32 {
    if atomic {
        return match send(Action::Atomic) {
            CONFIRMED => CONFIRMED,
            _ => ABORT,
        };
    }
    if send(Action::Claim) != CONFIRMED {
        return ABORT;
    }
    match send(Action::Issue) {
        CONFIRMED => match send(Action::Finish) {
            CONFIRMED => CONFIRMED,
            _ => ABORT,
        },
        CONFLICT => match send(Action::Reconcile) {
            CONFIRMED => CONFIRMED,
            REJECTED => REJECTED,
            _ => ABORT,
        },
        _ => ABORT,
    }
}

/// Validate one complete group and drive its durable state transitions.
/// The storage adapter must acknowledge each completed phase synchronously.
/// See README.md for the protocol and return codes.
///
/// # Safety
/// The engine and input must obey the nomos_plan lifetime requirements.
/// A non-null callback must use the declared ABI and stay live until return.
/// The caller owns the context and must keep it valid for the callback.
/// The callback must never unwind across the ABI, retain or modify the plan,
/// mutate the input or engine, or release the engine during this call.
#[no_mangle]
pub unsafe extern "C" fn nomos_execute(
    engine: *const Engine,
    data: *const u8,
    len: usize,
    atomic: u8,
    callback: Option<Callback>,
    ctx: *mut c_void,
) -> i32 {
    if engine.is_null() || atomic > 1 {
        return -1;
    }
    catch_unwind(|| {
        // SAFETY: the caller keeps both inputs immutable for this entire call.
        let engine = unsafe { &*engine };
        let requests = unsafe { input(data, len, MAX_REQUEST_BYTES) }?;
        let plan = engine.plan(requests)?;
        let Some(callback) = callback else {
            return Some(ABORT);
        };
        Some(drive(atomic == 1, |action| {
            // SAFETY: the plan is alive and immutable through every call.
            // Rust never dereferences the caller's opaque context.
            unsafe { callback(ctx, action as u8, plan.as_ptr(), plan.len()) }
        }))
    })
    .map(|code| code.unwrap_or(-1))
    .unwrap_or(-3)
}

/// Release an engine, or do nothing for a null pointer.
///
/// # Safety
/// Any non-null handle must be an unreleased value from nomos_new. All calls
/// using it must have finished, and no other thread may start using it.
#[no_mangle]
pub unsafe extern "C" fn nomos_free(engine: *mut Engine) {
    if !engine.is_null() {
        // SAFETY: the caller transfers exclusive ownership back exactly once.
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(engine) }));
    }
}

#[cfg(test)]
mod tests;
