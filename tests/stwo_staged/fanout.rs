use super::*;
use std::fmt::Write;
use std::path::{Path, PathBuf};

const BASE: &str = include_str!("../../examples/stwo_staged/verifier.ag");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Full,
    Compact,
    SingleKeyPaired,
}

impl Layout {
    fn group_width(self) -> usize {
        match self {
            Self::Full | Self::Compact => 1,
            Self::SingleKeyPaired => 2,
        }
    }
}

fn generated_source(parts: &[(u32, u32)], sizes: [usize; 2], layout: Layout) -> String {
    let single = layout == Layout::SingleKeyPaired;
    let group_width = layout.group_width();
    let group_count = parts.len().div_ceil(group_width);
    let (start, rest) = BASE.split_once("    cov_id left_id;").unwrap();
    let (_, rest) = rest.split_once("\n}").unwrap();
    let (after_state, rest) = rest.split_once("    spawns left").unwrap();
    let (_, rest) = rest.split_once("    emits next: Join {").unwrap();
    let (fork_common, rest) = rest.split_once("        QueryState left_state").unwrap();
    let (_, rest) = rest.split_once("        unrestricted(next.value);\n        become next <- Join(joined);").unwrap();
    let (query, rest) = rest.split_once("    observes left").unwrap();
    let (_, receipt) = rest.split_once("        AcceptedState verified").unwrap();

    let mut out = if single {
        let (setup, query) = start.split_once("state QueryState").unwrap();
        format!(
            "{setup}state QueryState{}",
            query.replace("    byte[32] query7_verifier_hash;\n    byte[32] query8_verifier_hash;", "    byte[32] verifier_hash;")
        )
    } else {
        start.to_owned()
    };
    for i in 0..group_count {
        writeln!(out, "    cov_id id{i};").unwrap();
    }
    write!(out, "\n}}{after_state}").unwrap();
    for i in 0..group_count {
        let outputs = if group_width == 2 { "b0: Query, b1: Query," } else { "b0: Query," };
        writeln!(out, "    spawns q{i} by id{i} {{ outputs {{ {outputs} }} }}").unwrap();
    }
    write!(out, "    emits next: Join {{{fork_common}").unwrap();
    for (i, (start, end)) in parts.iter().enumerate() {
        let verifier_fields = if !single {
            String::from(
                "            query7_verifier_hash: query7_verifier_hash,
            query8_verifier_hash: query8_verifier_hash,
            alternate_batch_size: alternate_batch_size,
            alternate_verifier_hash: alternate_verifier_hash,",
            )
        } else if (*end - *start) as usize == sizes[0] {
            "            verifier_hash: query7_verifier_hash,".to_owned()
        } else {
            assert_eq!((*end - *start) as usize, sizes[1]);
            "            verifier_hash: query8_verifier_hash,".to_owned()
        };
        let group = i / group_width;
        let member = i % group_width;
        writeln!(
            out,
            "        QueryState state{i} = {{
            coordinator: self.cov_id,
            transcript: transcript_hash,
{verifier_fields}
            cursor: {start},
            end: {end},
        }};
        unrestricted(q{group}.outputs.b{member}.value);"
        )
        .unwrap();
        if member == group_width - 1 {
            if group_width == 1 {
                writeln!(out, "        require q{group}.outputs become {{ b0 <- Query(state{i}), }};").unwrap();
            } else {
                let prior = i - 1;
                writeln!(out, "        require q{group}.outputs become {{ b0 <- Query(state{prior}), b1 <- Query(state{i}), }};")
                    .unwrap();
            }
        }
    }
    out.push_str(
        "        JoinState joined = {
            preprocessed_root: preprocessed_root,
            output_digest: output_digest,
            transcript: transcript_hash,
",
    );
    for i in 0..group_count {
        writeln!(out, "            id{i}: id{i},").unwrap();
    }
    out.push_str(
        "        };
        unrestricted(next.value);
        become next <- Join(joined);",
    );
    let query = if single {
        let (start, rest) = query.split_once("        bool alternate_enabled").unwrap();
        let companion_check = "        require(tx.inputs[1].scriptPubKey";
        let (_, rest) = rest.split_once(companion_check).unwrap();
        let (checks, rest) = rest.split_once("        require(cursor + batch_size <= end);").unwrap();
        let (_, rest) = rest.split_once("        require(OpTxPayloadSubstr(0, 4)").unwrap();
        let rest = rest.replace(
            "            query7_verifier_hash: query7_verifier_hash,\n            query8_verifier_hash: query8_verifier_hash,",
            "            verifier_hash: verifier_hash,",
        );
        format!(
            "{start}        require(batch_size == end - cursor);\n{companion_check}{checks}        require(OpTxPayloadSubstr(0, 4){rest}"
        )
    } else if sizes == [7, 8] {
        query.to_owned()
    } else {
        query
            .replace("batch_size == 7 || batch_size == 8", &format!("batch_size == {} || batch_size == {}", sizes[0], sizes[1]))
            .replace("if (batch_size == 8)", &format!("if (batch_size == {})", sizes[1]))
    };
    out.push_str(&query);
    for i in 0..group_count {
        let inputs = if group_width == 2 { "b0: Query, b1: Query," } else { "b0: Query," };
        writeln!(out, "    observes q{i} by self.id{i} {{ inputs {{ {inputs} }} }}").unwrap();
    }
    writeln!(out, "    emits next: Accepted {{").unwrap();
    for (i, (_, end)) in parts.iter().enumerate() {
        let group = i / group_width;
        let member = i % group_width;
        writeln!(
            out,
            "        require(q{group}.inputs.b{member}.cursor == {end} && q{group}.inputs.b{member}.end == {end});
        require(q{group}.inputs.b{member}.coordinator == self.cov_id && q{group}.inputs.b{member}.transcript == transcript);"
        )
        .unwrap();
    }
    write!(out, "        AcceptedState verified{receipt}").unwrap();
    if layout != Layout::Full {
        out = out
            .replace("    int alternate_batch_size;\n", "")
            .replace("    byte[32] alternate_verifier_hash;\n", "")
            .replace("            alternate_batch_size: alternate_batch_size,\n", "")
            .replace("            alternate_verifier_hash: alternate_verifier_hash,\n", "")
            .replace("        require(alternate_batch_size == 0 || alternate_batch_size == 9 || alternate_batch_size == 10);\n", "")
            .replace("        bool alternate_enabled = alternate_batch_size == 9 || alternate_batch_size == 10;\n", "")
            .replace(" || (alternate_enabled && batch_size == alternate_batch_size)", "")
            .replace("        if (alternate_enabled && batch_size == alternate_batch_size) {\n            verifier_hash = alternate_verifier_hash;\n        }\n", "")
            .replace("\n            || (alternate_enabled && (remaining == alternate_batch_size\n                || remaining == 7 + alternate_batch_size || remaining == 8 + alternate_batch_size))", "");
    }
    format!("// Generated by generated_source() in tests/stwo_staged/fanout.rs ({}-lane preset).\n{out}", parts.len())
}

fn source_path(n: usize) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("examples/stwo_staged/fanout/verifier-{n}.ag"))
}

fn add_batch_verifiers(
    session: &Session<'_>,
    actor_state: &mut State,
    sizes: [usize; 2],
    kernels: &BTreeMap<usize, Companion>,
    layout: Layout,
) {
    actor_state.extend(state! {
        query7_verifier_hash: kernels.get(&sizes[0]).unwrap_or(&session.queries[&TAIL_WIDTH]).redeem_script_hash(),
        query8_verifier_hash: kernels.get(&sizes[1]).unwrap_or(&session.queries[&FULL_WIDTH]).redeem_script_hash(),
    });
    if layout != Layout::Full {
        actor_state.remove("alternate_batch_size");
        actor_state.remove("alternate_verifier_hash");
    }
}

fn branch_ranges(widths: &[&[usize]]) -> Vec<(u32, u32)> {
    let mut cursor = 0;
    let parts: Vec<_> = widths
        .iter()
        .map(|widths| {
            let start = cursor;
            cursor += widths.iter().sum::<usize>() as u32;
            (start, cursor)
        })
        .collect();
    assert_eq!(cursor, 70);
    parts
}

fn measure(fixture: &Fixture, widths: &[&[usize]], sizes: [usize; 2], layout: Layout) {
    let n = widths.len();
    let group_width = layout.group_width();
    assert_eq!(n % group_width, 0);
    let parts = branch_ranges(widths);
    println!("FANOUT start {n}");
    let dir = tempfile::tempdir().unwrap();
    let artifact = if n == 3 { compile_actors() } else { argent::build_file(source_path(n), dir.path().join("build")).unwrap() };
    println!("FANOUT compile ok {n}");
    let session = Session::new(&artifact, fixture, None);
    let kernels: BTreeMap<usize, Companion> = sizes
        .into_iter()
        .filter(|size| *size != TAIL_WIDTH && *size != FULL_WIDTH)
        .map(|size| (size, Companion::new(build_batch(size))))
        .collect();
    let kernel = |size| kernels.get(&size).unwrap_or_else(|| &session.queries[&size]);
    let query_state = |coordinator, cursor, end| {
        let mut s = session.query_state(coordinator, cursor, end);
        add_batch_verifiers(&session, &mut s, sizes, &kernels, layout);
        if layout == Layout::SingleKeyPaired {
            let start = parts.iter().find(|(_, stop)| *stop == end).unwrap().0;
            s.remove("query7_verifier_hash");
            s.remove("query8_verifier_hash");
            s.extend(state! { verifier_hash: kernel((end - start) as usize).redeem_script_hash() });
        }
        s
    };
    let mut setup_state = session.setup_state();
    add_batch_verifiers(&session, &mut setup_state, sizes, &kernels, layout);
    let join_state = |ids: Vec<Hash>| {
        if n == 3 {
            return session.join_state(ids.try_into().unwrap());
        }
        let mut state = session.receipt_state();
        for (i, id) in ids.into_iter().enumerate() {
            state.insert(format!("id{i}"), ArtifactValue::Bytes(id.as_bytes().to_vec()));
        }
        state
    };

    let groups =
        (0..n).map(|i| if n == 3 { GROUPS[i].to_owned() } else { format!("spawn::q{}", i / group_width) }).collect::<Vec<_>>();
    let funding = Companion::new(vec![OpTrue]);
    let mut ledger = Ledger::default();
    let setup_value = n as u64 * BRANCH_VALUE + JOIN_VALUE - COMPANION_VALUE + TRANSACTION_FEE;
    let needed = widths.iter().map(|widths| widths.iter().copied().collect::<std::collections::BTreeSet<_>>()).collect::<Vec<_>>();
    let companion_count = 1 + needed.iter().map(|set| set.len() as u64).sum::<u64>();
    let funding_value = setup_value + companion_count * COMPANION_VALUE + TRANSACTION_FEE;
    let seed = ledger.fund(funding.spk.clone(), funding_value);
    let mut launch = funding
        .spend(TxContext::new(), &seed)
        .actor_genesis_output(0, "launch::session", "Setup", setup_state.clone(), setup_value)
        .output(session.setup.spk.clone(), None, COMPANION_VALUE);
    for sizes in &needed {
        for &size in sizes {
            launch = launch.output(kernel(size).spk.clone(), None, COMPANION_VALUE);
        }
    }
    let launch = session.builder.build(&launch).unwrap();
    let (coins, measurement) = ledger.accept_measured("fund", launch);
    println!("FANOUT {n} fund {measurement:?}");
    let mut coins = coins.into_iter();
    let setup_actor = coins.next().unwrap();
    let setup_coin = coins.next().unwrap();
    let coordinator_id = setup_actor.covenant();
    let mut companions = needed
        .iter()
        .map(|sizes| sizes.iter().map(|&size| (size, coins.next().unwrap())).collect::<BTreeMap<_, _>>())
        .collect::<Vec<_>>();
    assert!(coins.next().is_none());

    let mut context = session.setup.spend(
        TxContext::new().payload(session.statement()).actor_input(
            "Setup",
            setup_state,
            EntryCall::new("fork"),
            setup_actor.outpoint,
            setup_actor.entry.clone(),
            0,
        ),
        &setup_coin,
    );
    for (group, &(start, end)) in groups.iter().zip(&parts) {
        context = context.actor_genesis_output(0, group, "Query", query_state(coordinator_id, start, end), BRANCH_VALUE);
    }
    let context = context.actor_output(
        "Join",
        state_with(|state| {
            join_state(groups.iter().step_by(group_width).map(|group| state.genesis_covenant_id(0, group).unwrap()).collect())
        }),
        CovenantBinding::new(0, coordinator_id),
        JOIN_VALUE,
    );
    let fork = session.builder.build(&context).unwrap();
    let (mut branches, measurement) = ledger.accept_measured("setup/fork", fork);
    println!("FANOUT {n} fork {measurement:?}");
    let coordinator = branches.pop().unwrap();
    assert_eq!(coordinator.covenant(), coordinator_id);
    let ids = branches
        .chunks_exact(group_width)
        .map(|members| {
            let id = members[0].covenant();
            assert!(members.iter().all(|member| member.covenant() == id));
            id
        })
        .collect::<Vec<_>>();
    assert_eq!(ids.iter().collect::<std::collections::HashSet<_>>().len(), n / group_width);

    let initial_branches = (group_width > 1).then(|| branches.clone());
    let mut query_total = [0_u64; 4];
    let mut query_count = 0;
    let mut query_max = [0_u64; 4];
    for ((coin, sizes), (&(mut cursor, end), companions)) in branches.iter_mut().zip(widths).zip(parts.iter().zip(&mut companions)) {
        for &size in *sizes {
            let next_cursor = cursor + size as u32;
            let companion = &companions[&size];
            let key = kernel(size);
            let context = TxContext::new()
                .payload(session.query_payload(cursor, size))
                .actor_input(
                    "Query",
                    query_state(coordinator_id, cursor, end),
                    EntryCall::new("advance").args(args![size as i64]),
                    coin.outpoint,
                    coin.entry.clone(),
                    0,
                )
                .actor_output(
                    "Query",
                    query_state(coordinator_id, next_cursor, end),
                    CovenantBinding::new(0, coin.covenant()),
                    coin.entry.amount - TRANSACTION_FEE,
                )
                .output(key.spk.clone(), None, companion.entry.amount);
            let tx = session.builder.build(&key.spend(context, companion)).unwrap();
            let (outputs, metric) = ledger.accept_measured("query", tx);
            let [next, next_companion] = outputs.try_into().unwrap();
            assert_eq!(next.covenant(), coin.covenant());
            *coin = next;
            companions.insert(size, next_companion);
            cursor = next_cursor;
            let metrics = [metric.estimated_bytes, metric.compute_mass, metric.transient_mass, metric.input_units.iter().sum()];
            for i in 0..metrics.len() {
                query_total[i] += metrics[i];
                query_max[i] = query_max[i].max(metrics[i]);
            }
            query_count += 1;
        }
        assert_eq!(cursor, end);
    }
    println!("FANOUT {n} query count={query_count} totals={query_total:?} max={query_max:?}");

    let build_join = |branches: &[Coin], completed: bool| {
        let mut join = TxContext::new().actor_input(
            "Join",
            join_state(ids.clone()),
            EntryCall::new("accept"),
            coordinator.outpoint,
            coordinator.entry.clone(),
            0,
        );
        let mut total = coordinator.entry.amount;
        for (coin, &(start, end)) in branches.iter().zip(&parts) {
            let cursor = if completed { end } else { start };
            join = join.actor_input(
                "Query",
                query_state(coordinator_id, cursor, end),
                EntryCall::new("finish"),
                coin.outpoint,
                coin.entry.clone(),
                0,
            );
            total += coin.entry.amount;
        }
        session.builder.build(&join.actor_output(
            "Accepted",
            session.receipt_state(),
            CovenantBinding::new(0, coordinator_id),
            total - TRANSACTION_FEE,
        ))
    };
    let join = build_join(&branches, true).unwrap();
    if let Some(initial) = initial_branches {
        reject_input(build_join(&initial, false), 0, "premature paired join");
        let mut swapped = join.clone();
        swapped.inputs.swap(1, 2);
        let mut entries = vec![coordinator.entry.clone()];
        entries.extend(branches.iter().map(|branch| branch.entry.clone()));
        entries.swap(1, 2);
        execute_input_with_covenants(&swapped, entries.clone(), 1).expect("the first swapped shard still finishes");
        execute_input_with_covenants(&swapped, entries.clone(), 2).expect("the second swapped shard still finishes");
        assert!(
            execute_input_with_covenants(&swapped, entries, 0).is_err(),
            "join accepted swapped endpoints under the same covenant ID"
        );
        println!("FANOUT {n} paired join rejected premature completion and same-ID endpoint swapping");
    }
    let (receipt, measurement) = ledger.accept_measured("join", join);
    assert_eq!(receipt[0].covenant(), coordinator_id);
    assert_eq!(
        receipt[0].entry.script_public_key,
        session.builder.script_public_key_for_actor("Accepted", session.receipt_state()).unwrap()
    );
    println!("FANOUT {n} join {measurement:?}");
    ledger.report();
}

fn preset(n: usize) -> (Layout, [usize; 2], Vec<&'static [usize]>) {
    match n {
        3 => (Layout::Full, [7, 8], vec![&[8, 8, 8], &[8, 8, 7], &[8, 8, 7]]),
        6 => (Layout::Full, [7, 8], vec![&[7, 7], &[8, 8], &[8, 8], &[8], &[8], &[8]]),
        9 => (Layout::Full, [7, 8], (0..n).map(|i| if i < 2 { &[7][..] } else { &[8][..] }).collect()),
        12 => (Layout::Full, [5, 6], (0..n).map(|i| if i < 2 { &[5][..] } else { &[6][..] }).collect()),
        14 => (Layout::Full, [5, 5], vec![&[5][..]; n]),
        15 => (Layout::Full, [4, 5], (0..n).map(|i| if i < 10 { &[5][..] } else { &[4][..] }).collect()),
        18 => (Layout::Compact, [3, 4], (0..n).map(|i| if i < 2 { &[3][..] } else { &[4][..] }).collect()),
        20 => (Layout::SingleKeyPaired, [3, 4], (0..n).map(|i| if i < 10 { &[3][..] } else { &[4][..] }).collect()),
        _ => panic!("unsupported STWO_FANOUT_WIDTHS entry {n}"),
    }
}

fn check_generated_sources() {
    for n in [6, 9, 12, 14, 15, 18, 20] {
        let (layout, sizes, batches) = preset(n);
        let generated = generated_source(&branch_ranges(&batches), sizes, layout);
        let path = source_path(n);
        let checked_in = std::fs::read(&path).unwrap_or_else(|error| panic!("could not read {}: {error}", path.display()));
        assert!(checked_in == generated.as_bytes(), "{} differs from the generated source", path.display());
    }
}

#[test]
fn measure_real_fork_join() {
    check_generated_sources();
    let fixture = super::super::fixture::load_fixture();
    let widths = match std::env::var("STWO_FANOUT_WIDTHS") {
        Ok(widths) => widths,
        Err(std::env::VarError::NotPresent) => "3,9,14,18,20".to_owned(),
        Err(error) => panic!("could not read STWO_FANOUT_WIDTHS: {error}"),
    };
    for width in widths.split(',') {
        let n = width.trim().parse::<usize>().unwrap_or_else(|_| panic!("invalid STWO_FANOUT_WIDTHS entry {width:?}"));
        let (layout, sizes, batches) = preset(n);
        measure(&fixture, &batches, sizes, layout);
    }
}
