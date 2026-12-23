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
