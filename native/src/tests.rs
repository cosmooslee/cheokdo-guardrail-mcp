use super::*;

const A: &str = "0123456789abcdeffedcba9876543210";
const B: &str = "f123456789abcdeffedcba9876543210";

fn fixture() -> Engine {
    Engine::compile(&format!(
        "{B}|z|Bob|carrier:2|3\n{A}|z|Bob|carrier:1|7\n{A}|a|Ann|carrier:1|21\n"
    ))
    .unwrap()
}

#[test]
fn sorts_ledgers_and_preserves_input_order_inside_each_group() {
    let requests = format!("{B}|Bob|z\n{A}|Bob|z\n{A}|Ann|a\n");
    let expected = format!("[[\"{A}\",28,[1,0]],[\"{B}\",3,[0]]]");
    assert_eq!(fixture().plan(&requests).unwrap(), expected);
}

#[test]
fn indexes_match_postgres_c_collation() {
    let jobs = [
        "a", "A_", "A.", "A-", "Aa", "A:", "A1", "A", "20", "2", "100",
    ];
    let mut rows = String::new();
    let mut requests = String::new();
    for job in jobs {
        writeln!(rows, "{A}|{job}|a|c|1").unwrap();
        writeln!(requests, "{A}|a|{job}").unwrap();
    }
    let engine = Engine::compile(&rows).unwrap();
    assert_eq!(
        engine.plan(&requests).unwrap(),
        format!("[[\"{A}\",11,[10,8,5,4,9,7,6,3,2,1,0]]]")
    );
}

#[test]
fn rejects_ambiguous_or_malformed_catalogs() {
    let line = format!("{A}|a|a|f|1\n");
    for bad in [
        "".to_string(),
        line.trim_end().to_string(),
        format!("{line}\n"),
        format!("{line}{line}"),
        format!("{line}{A}|a|b|g|2\n"),
        format!("{A}|a|a|f|1|\n"),
        format!("{A}|a|a|1\n"),
        format!("{A}|a|a|f|1\r\n"),
        format!("{A}|a|a|f|1\0\n"),
        format!("{}|a|a|f|1\n", A.to_ascii_uppercase()),
        format!("{}|a|a|f|1\n", &A[..31]),
        format!("{A}a|a|a|f|1\n"),
        format!("{}|a|a|f|1\n", "g".repeat(32)),
    ] {
        assert!(Engine::compile(&bad).is_none(), "{bad:?}");
    }
    for bad in [
        "",
        "-a",
        "a\t",
        "a b",
        "a|b",
        "a\0",
        "a/b",
        "a가",
        &"a".repeat(129),
    ] {
        for row in [
            format!("{A}|{bad}|a|a|1\n"),
            format!("{A}|a|{bad}|a|1\n"),
            format!("{A}|a|a|{bad}|1\n"),
        ] {
            assert!(Engine::compile(&row).is_none(), "{row:?}");
        }
    }
    let long = "9".repeat(128);
    let good = format!("{A}|{long}|{long}|{long}|{MAX_AMOUNT}\n");
    assert_eq!(good.len() * MAX_ORDERS, MAX_CATALOG_BYTES);
    assert!(Engine::compile(&good).is_some());
}

#[test]
fn krw_is_a_bounded_positive_canonical_integer() {
    for cost in [
        "",
        "+1",
        "0",
        "01",
        "-1",
        " 1",
        "1.0",
        "1e3",
        "true",
        "1000000000000001",
        "18446744073709551616",
    ] {
        assert!(Engine::compile(&format!("{A}|a|a|f|{cost}\n")).is_none());
    }
}

#[test]
fn malformed_or_repeated_member_rejects_the_entire_request() {
    let engine = fixture();
    let first = format!("{A}|Bob|z\n");
    for tail in [
        first.clone(),
        format!("{B}|Bob|z\n{A}|Bob|z\n"),
        format!("{A}|bob|z\n"),
        format!("{A}|Ann|z\n"),
        format!("{A}|Bob|unknown\n"),
        format!("{A}|Bob|z|1\n"),
        format!("{B}|Bob|z"),
        format!("{B}|Bob|z\r\n"),
        "a|Bob|z\n".into(),
        "\n".into(),
    ] {
        assert!(engine.plan(&format!("{first}{tail}")).is_none(), "{tail:?}");
    }
    assert!(engine.plan("").is_none());
    assert!(engine.plan(&first).is_some());
}

#[test]
fn largest_batch_sums_without_rounding_and_rejects_member_129() {
    let mut rows = String::new();
    let mut requests = String::new();
    for i in 0..=MAX_BATCH {
        writeln!(rows, "{A}|{i:03}|a|f|{MAX_AMOUNT}").unwrap();
        if i < MAX_BATCH {
            writeln!(requests, "{A}|a|{i:03}").unwrap();
        }
    }
    let engine = Engine::compile(&rows).unwrap();
    let indexes: Vec<_> = (0..128).map(|i| i.to_string()).collect();
    let expected = format!("[[\"{A}\",128000000000000000,[{}]]]", indexes.join(","));
    assert_eq!(engine.plan(&requests).unwrap(), expected);
    writeln!(requests, "{A}|a|128").unwrap();
    assert!(engine.plan(&requests).is_none());
}

#[test]
fn sixty_four_ledgers_can_share_job_names_but_a_sixty_fifth_is_rejected() {
    let mut rows = String::new();
    let mut requests = String::new();
    for i in 0..64 {
        for job in ["a", "b"] {
            writeln!(rows, "{i:032x}|{job}|user|carrier|{MAX_AMOUNT}").unwrap();
            writeln!(requests, "{i:032x}|user|{job}").unwrap();
        }
    }
    let engine = Engine::compile(&rows).unwrap();
    let result = engine.plan(&requests).unwrap();
    assert_eq!(result.matches(",2000000000000000,[0,1]").count(), 64);
    assert!(result.len() <= MAX_PLAN_BYTES);
    writeln!(rows, "{B}|a|user|carrier|1").unwrap();
    assert!(Engine::compile(&rows).is_none());
}

#[test]
fn ffi_owns_the_catalog_and_never_publishes_partial_plans() {
    let mut data = format!("{A}|a|b|c|1\n").into_bytes();
    let job = format!("{A}|b|a\n");
    let expected = format!("[[\"{A}\",1,[0]]]");
    // SAFETY: all buffers are live and disjoint. Free the handle once, at the end.
    unsafe {
        let engine = nomos_new(data.as_ptr(), data.len());
        assert!(!engine.is_null());
        data.fill(0);
        let mut buf = [0xffu8; 256];
        let out = buf.as_mut_ptr();
        assert_eq!(
            nomos_plan(engine, job.as_ptr(), job.len(), out, expected.len() - 1),
            -2
        );
        assert_eq!(
            nomos_plan(engine, job.as_ptr(), job.len() - 1, out, buf.len()),
            -1
        );
        assert_eq!(nomos_plan(engine, [0xff].as_ptr(), 1, out, buf.len()), -1);
        assert_eq!(nomos_plan(engine, ptr::null(), 0, out, buf.len()), -1);
        assert_eq!(
            nomos_plan(engine, job.as_ptr(), job.len(), ptr::null_mut(), 0),
            -1
        );
        assert_eq!(
            nomos_plan(ptr::null(), job.as_ptr(), job.len(), out, buf.len()),
            -1
        );
        assert_eq!(buf, [0xffu8; 256]);
        let n = nomos_plan(engine, job.as_ptr(), job.len(), out, expected.len());
        assert_eq!(n, expected.len() as isize);
        assert_eq!(&buf[..expected.len()], expected.as_bytes());
        assert_eq!(buf[expected.len()], 0xff);
        nomos_free(engine);
    }
}

#[test]
fn ffi_declines_bad_catalog_input_and_excess_request_bytes() {
    let rows = format!("{A}|a|b|c|1\n");
    let oversized = vec![b'a'; MAX_REQUEST_BYTES + 1];
    let mut buf = [0xffu8; 256];
    // SAFETY: the null handles and actual allocation lengths satisfy the ABI.
    unsafe {
        assert!(nomos_new(ptr::null(), 0).is_null());
        assert!(nomos_new([0xff].as_ptr(), 1).is_null());
        assert!(nomos_new(rows.as_ptr(), rows.len() - 1).is_null());
        nomos_free(ptr::null_mut());
        let engine = nomos_new(rows.as_ptr(), rows.len());
        assert!(!engine.is_null());
        assert_eq!(
            nomos_plan(
                engine,
                oversized.as_ptr(),
                oversized.len(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            -1
        );
        assert_eq!(buf, [0xffu8; 256]);
        nomos_free(engine);
    }
}

#[test]
fn concurrent_readers_never_share_batch_state() {
    let engine = fixture();
    std::thread::scope(|scope| {
        for i in 0..8 {
            let key = if i % 2 == 0 { A } else { B };
            let amount = if key == A { 7 } else { 3 };
            let index = if key == A { 1 } else { 0 };
            let engine = &engine;
            scope.spawn(move || {
                let job = format!("{key}|Bob|z\n");
                let expected = format!("[[\"{key}\",{amount},[{index}]]]");
                for _ in 0..256 {
                    assert_eq!(engine.plan(&job).unwrap(), expected);
                }
            });
        }
    });
}

#[derive(Default)]
struct Adapter {
    replies: Vec<i32>,
    calls: Vec<u8>,
    plans: Vec<Vec<u8>>,
}

unsafe extern "C" fn storage(ctx: *mut c_void, action: u8, data: *const u8, len: usize) -> i32 {
    // SAFETY: execute() exclusively borrows a live Adapter. The engine keeps
    // the plan allocated for this callback. Store copies for inspection.
    let adapter = unsafe { &mut *ctx.cast::<Adapter>() };
    let plan = unsafe { slice::from_raw_parts(data, len) };
    let index = adapter.calls.len();
    adapter.calls.push(action);
    adapter.plans.push(plan.to_vec());
    adapter.replies.get(index).copied().unwrap_or(-99)
}

fn execute(engine: &Engine, requests: &[u8], mode: u8, replies: &[i32]) -> (i32, Adapter) {
    let mut adapter = Adapter {
        replies: replies.to_vec(),
        ..Adapter::default()
    };
    // SAFETY: the context stays exclusively owned by the callback while
    // requests and the compiled engine stay live and read-only.
    let code = unsafe {
        nomos_execute(
            engine,
            requests.as_ptr(),
            requests.len(),
            mode,
            Some(storage),
            ptr::addr_of_mut!(adapter).cast(),
        )
    };
    (code, adapter)
}

#[test]
fn one_immutable_plan_drives_every_confirmed_phase() {
    let engine = fixture();
    let requests = format!("{B}|Bob|z\n{A}|Bob|z\n{A}|Ann|a\n");
    let plan = engine.plan(&requests).unwrap();
    for (mode, replies, actions, expected) in [
        (0, vec![1, 1, 1], vec![1, 2, 3], 1),
        (0, vec![1, 2, 1], vec![1, 2, 4], 1),
        (0, vec![1, 2, 3], vec![1, 2, 4], 3),
        (1, vec![1], vec![5], 1),
    ] {
        let (result, trace) = execute(&engine, requests.as_bytes(), mode, &replies);
        assert_eq!(result, expected);
        assert_eq!(trace.calls, actions);
        assert_eq!(trace.plans, vec![plan.as_bytes(); actions.len()]);
    }
}

#[test]
fn uncertain_or_out_of_phase_acks_never_advance_or_retry() {
    let engine = fixture();
    let job = format!("{A}|Bob|z\n");
    for (mode, prefix, actions, valid) in [
        (0, vec![], vec![1], vec![1]),
        (0, vec![1], vec![1, 2], vec![1, 2]),
        (0, vec![1, 1], vec![1, 2, 3], vec![1]),
        (0, vec![1, 2], vec![1, 2, 4], vec![1, 3]),
        (1, vec![], vec![5], vec![1]),
    ] {
        for ack in [i32::MIN, -3, -2, -1, 0, 2, 3, 4, 255, i32::MAX] {
            if valid.contains(&ack) {
                continue;
            }
            let mut replies = prefix.clone();
            replies.extend([ack, 1, 1, 1]);
            let (code, trace) = execute(&engine, job.as_bytes(), mode, &replies);
            assert_eq!(code, -2);
            assert_eq!(trace.calls, actions);
        }
    }
}

#[test]
fn execution_rejects_the_whole_batch_before_any_callback() {
    let engine = fixture();
    let job = format!("{A}|Bob|z\n");
    for bad in [
        vec![],
        vec![0xff],
        format!("{job}{job}").into_bytes(),
        format!("{job}{B}|Ann|z\n").into_bytes(),
        format!("{job}{B}|Bob|bad\n").into_bytes(),
        format!("{job}no-final-newline").into_bytes(),
    ] {
        for mode in [0, 1] {
            let (code, trace) = execute(&engine, &bad, mode, &[1, 1, 1]);
            assert_eq!(code, -1);
            assert!(trace.calls.is_empty());
        }
    }
    for mode in [2, 255] {
        let (code, trace) = execute(&engine, job.as_bytes(), mode, &[1, 1, 1]);
        assert_eq!(code, -1);
        assert!(trace.calls.is_empty());
    }
    // SAFETY: no callback means no access to the null context.
    unsafe {
        assert_eq!(
            nomos_execute(
                ptr::null(),
                job.as_ptr(),
                job.len(),
                0,
                None,
                ptr::null_mut()
            ),
            -1
        );
        assert_eq!(
            nomos_execute(&engine, job.as_ptr(), job.len(), 0, None, ptr::null_mut()),
            -2
        );
    }
}

#[test]
fn overlapping_calls_keep_confirmation_state_local() {
    let engine = fixture();
    let job = format!("{A}|Bob|z\n");
    std::thread::scope(|scope| {
        // The storage adapter arbitrates identical claims. A denied claim
        // must never borrow the other caller's authorization.
        let admitted = scope.spawn(|| execute(&engine, job.as_bytes(), 0, &[1, 1, 1]));
        let denied = scope.spawn(|| execute(&engine, job.as_bytes(), 0, &[0, 1, 1]));
        let (code, trace) = admitted.join().unwrap();
        assert_eq!((code, trace.calls), (1, vec![1, 2, 3]));
        let (code, trace) = denied.join().unwrap();
        assert_eq!((code, trace.calls), (-2, vec![1]));
    });
}
