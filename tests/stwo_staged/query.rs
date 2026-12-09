//! Stwo query batches for the 70-query Cairo recursion profile from Rusty Kaspa PR #1195.

use super::emitter::{G, P, Pt, ZERO, e4, ept, eq_};
use kaspa_txscript::opcodes::codes::*;
use std::collections::BTreeSet;

pub(super) const QUERY_COUNT: usize = 70;
pub(super) const LOG_TRACE_SIZE: u32 = 21;
pub(super) const LOG_EVAL_SIZE: u32 = LOG_TRACE_SIZE + 1;
pub(super) const LAYER_COUNT: usize = LOG_TRACE_SIZE as usize;
pub(super) const GROUP_COUNT: usize = 13;
pub(super) const COMPONENT_LOG_SIZES: [u32; 11] = [17, 21, 17, 18, 20, 16, 20, 8, 14, 18, 16];
pub(super) const TRACE_COLUMNS: [usize; 11] = [4, 12, 20, 4, 52, 2, 16, 1, 1, 1, 1];
pub(super) const INTERACTION_COLUMNS: [usize; 11] = [4, 8, 24, 12, 52, 4, 32, 4, 4, 4, 4];
pub(super) const COLUMN_COUNTS: [usize; 4] = [45, 114, 152, 8];

pub(super) const CONTEXT_LEN: usize = 2240;
pub(super) const RECORD_LEN: usize = 12156;
const SLOT_LEN: usize = 4;
const HASH_LEN: usize = 32;
const QM31_LEN: usize = 16;
const TRACE_ROOTS: usize = SLOT_LEN;
const FRI_ROOTS: usize = TRACE_ROOTS + COLUMN_COUNTS.len() * HASH_LEN;
const FRI_CHALLENGES: usize = FRI_ROOTS + LAYER_COUNT * HASH_LEN;
const FINAL_VALUE: usize = FRI_CHALLENGES + LAYER_COUNT * QM31_LEN;
const QUOTIENT_CHALLENGE: usize = FINAL_VALUE + QM31_LEN;
const GROUPS: usize = QUOTIENT_CHALLENGE + QM31_LEN;
const CHANNEL_SEED: usize = GROUPS + GROUP_COUNT * 5 * QM31_LEN;
const RECORD_START: usize = CHANNEL_SEED + HASH_LEN;

pub(super) fn payload_len(width: usize) -> usize {
    RECORD_START + RECORD_LEN * width
}

pub(super) fn leaf_order(tree: usize) -> Vec<usize> {
    let columns = match tree {
        1 => TRACE_COLUMNS,
        2 => INTERACTION_COLUMNS,
        _ => return (0..COLUMN_COUNTS[tree]).collect(),
    };
    let sizes: Vec<u32> =
        COMPONENT_LOG_SIZES.into_iter().zip(columns).flat_map(|(log, count)| std::iter::repeat_n(log, count)).collect();
    let mut order: Vec<usize> = (0..COLUMN_COUNTS[tree]).collect();
    order.sort_by_key(|&column| (sizes[column], column));
    order
}

/// Responses in transcript order as (tree, column, point group) tuples.
/// The last four interaction columns of each component are cumulative.
pub(super) fn responses() -> Vec<(usize, usize, usize)> {
    let mut responses = Vec::new();
    for (tree, count) in [(0, COLUMN_COUNTS[0]), (1, COLUMN_COUNTS[1])] {
        responses.extend((0..count).map(|column| (tree, column, 0)));
    }
    let mut start = 0;
    for (component, count) in INTERACTION_COLUMNS.into_iter().enumerate() {
        let previous = if component == 0 { 1 } else { component + 2 };
        for column in start..start + count {
            if column >= start + count - 4 {
                responses.extend([(2, column, previous), (2, column, 2)]);
            }
            responses.push((2, column, 0));
        }
        start += count;
    }
    responses.extend((0..COLUMN_COUNTS[3]).map(|column| (3, column, 0)));
    responses
}

fn mul(a: u32, b: u32) -> u32 {
    (u64::from(a) * u64::from(b) % u64::from(P)) as u32
}

pub(super) fn gen_pt(log: u32) -> Pt {
    let mut point = [2, 1268011823];
    for _ in log..31 {
        let [x, y] = point;
        point = [(mul(x, x) + P - mul(y, y)) % P, mul(2, mul(x, y))];
    }
    point
}

pub(super) struct RecordLayout {
    pub(super) leaves: [usize; 4],
    pub(super) trace_paths: [usize; 4],
    pub(super) fri_values: [usize; LAYER_COUNT],
    pub(super) fri_paths: [usize; LAYER_COUNT],
}

pub(super) fn record_layout() -> RecordLayout {
    let mut cursor = 0;
    let mut field = |len| {
        let start = cursor;
        cursor += len;
        start
    };
    let mut leaves = [0; 4];
    let mut trace_paths = [0; 4];
    for (i, cols) in COLUMN_COUNTS.into_iter().enumerate() {
        leaves[i] = field(4 * cols);
        trace_paths[i] = field(LOG_EVAL_SIZE as usize * HASH_LEN);
    }
    let mut fri_values = [0; LAYER_COUNT];
    let mut fri_paths = [0; LAYER_COUNT];
    for i in 0..LAYER_COUNT {
        fri_values[i] = field(2 * QM31_LEN);
        fri_paths[i] = field((LOG_EVAL_SIZE as usize - i - 1) * HASH_LEN);
    }
    assert_eq!(cursor, RECORD_LEN);
    RecordLayout { leaves, trace_paths, fri_values, fri_paths }
}

fn conjugate(g: &mut G, slot: &str) {
    g.take(slot);
    g.dup();
    g.substr(0, 4);
    g.data(&e4(0));
    g.roll(2);
    g.substr(4, 8);
    g.f(OpQm31Sub);
    g.cat();
    g.name(slot);
}

fn merkle_path(g: &mut G, start: usize, depth: usize) {
    g.swap();
    for height in 0..depth {
        g.read(start + height * HASH_LEN, HASH_LEN);
        g.num(2);
        g.op(OpPick, 1, Some(0));
        g.num(2);
        g.op(OpMod, 2, Some(0));
        g.iff(G::swap);
        g.cat();
        g.blake();
        if height + 1 < depth {
            g.swap();
            g.num(2);
            g.op(OpDiv, 2, Some(0));
            g.swap();
        }
    }
    g.op(OpNip, 2, Some(HASH_LEN));
}

fn read_first_slot(g: &mut G, width: usize) {
    g.read(0, SLOT_LEN);
    g.data(&[0]);
    g.cat();
    g.op(OpBin2Num, 1, Some(0));
    g.name("first_slot");
    g.pick("first_slot");
    g.num(0);
    g.num((QUERY_COUNT - width + 1) as i64);
    g.op(OpWithin, 3, Some(0));
    g.op(OpVerify, 1, None);
}

fn draw_query(g: &mut G) {
    // The channel emits eight LE u32 positions from each BLAKE2s draw.
    g.read(CHANNEL_SEED, HASH_LEN);
    g.pick("slot");
    g.num(8);
    g.op(OpDiv, 2, Some(0));
    g.num(5);
    g.op(OpNum2Bin, 2, Some(5));
    g.cat();
    g.blake();
    g.take("slot");
    g.num(8);
    g.op(OpMod, 2, Some(0));
    g.num(4);
    g.op(OpMul, 2, Some(0));
    g.substr_dyn(4);
    g.data(&[0]);
    g.cat();
    g.num(1 << LOG_EVAL_SIZE);
    g.op(OpMod, 2, Some(0));
    g.name("query");

    g.data(&ept(gen_pt(LOG_EVAL_SIZE + 1)));
    g.name("point");
    for i in 1..LOG_EVAL_SIZE {
        g.bit("query", i);
        g.iff(|g| {
            g.take("point");
            g.data(&ept(gen_pt(i)));
            g.f(OpQm31Mul);
            g.name("point");
        });
    }
    g.bit("query", 0);
    g.iff(|g| conjugate(g, "point"));
}

fn trace_openings(g: &mut G, layout: &RecordLayout, record: usize) {
    for (tree, count) in COLUMN_COUNTS.into_iter().enumerate() {
        g.read(record + layout.leaves[tree], 4 * count);
        g.blake();
        g.pick("query");
        merkle_path(g, record + layout.trace_paths[tree], LOG_EVAL_SIZE as usize);
        g.read(TRACE_ROOTS + HASH_LEN * tree, HASH_LEN);
        g.check("trace Merkle root");
    }
}

fn deep_quotient(g: &mut G, layout: &RecordLayout, record: usize) {
    let sample_positions: [_; 4] = std::array::from_fn(|tree| {
        let mut positions = vec![0; COLUMN_COUNTS[tree]];
        for (offset, column) in leaf_order(tree).into_iter().enumerate() {
            positions[column] = record + layout.leaves[tree] + 4 * offset;
        }
        positions
    });
    let mut groups: [Vec<_>; GROUP_COUNT] = std::array::from_fn(|_| Vec::new());
    for (i, (tree, column, group)) in responses().into_iter().enumerate() {
        groups[group].push((i, sample_positions[tree][column]));
    }
    let mut exponents = BTreeSet::new();
    for group in &groups {
        exponents.insert(group[0].0);
        exponents.extend(group.windows(2).map(|pair| pair[1].0 - pair[0].0));
    }
    exponents.remove(&0);
    let largest = *exponents.last().unwrap();
    let binary_powers: Vec<usize> = (0..=largest.ilog2()).map(|bit| 1 << bit).collect();
    let power = |exponent| format!("quotient challenge^{exponent}");
    g.read(QUOTIENT_CHALLENGE, QM31_LEN);
    g.name(&power(1));
    for &exponent in binary_powers.iter().skip(1) {
        g.pick(&power(exponent / 2));
        g.dup();
        g.f(OpQm31Mul);
        g.name(&power(exponent));
    }
    for &exponent in exponents.iter().filter(|exponent| !exponent.is_power_of_two()) {
        let mut factors = binary_powers.iter().copied().filter(|&bit| exponent & bit != 0);
        g.pick(&power(factors.next().unwrap()));
        for factor in factors {
            g.pick(&power(factor));
            g.f(OpQm31Mul);
        }
        g.name(&power(exponent));
    }
    for exponent in binary_powers {
        if !exponents.contains(&exponent) {
            g.drop_slot(&power(exponent));
        }
    }
    g.pick("point");
    g.substr(0, 4);
    g.name("x");
    g.pick("point");
    g.substr(4, 8);
    g.name("y");
    g.data(&eq_([0, 0, P - 2, 0]));
    g.name("quotient scale");

    g.data(&eq_(ZERO));
    g.name("value");
    for (group, samples) in groups.iter().enumerate() {
        // Evaluate the sum of samples weighted by their original transcript exponents.
        // Horner steps traverse each group's sparse exponents from highest to lowest.
        let &(mut exponent, offset) = samples.last().unwrap();
        g.read(offset, 4);
        for &(next_exponent, offset) in samples.iter().rev().skip(1) {
            g.pick(&power(exponent - next_exponent));
            g.f(OpQm31Mul);
            g.read(offset, 4);
            g.f(OpQm31Add);
            exponent = next_exponent;
        }
        if exponent != 0 {
            g.pick(&power(exponent));
            g.f(OpQm31Mul);
        }
        g.pick("quotient scale");
        g.f(OpQm31Mul);
        g.name("weighted samples");

        let [a, b, d, e, f] = std::array::from_fn(|term| GROUPS + (5 * group + term) * QM31_LEN);
        // (a*y + b - d*sum) / (d*x - e*y - f).
        g.read(d, QM31_LEN);
        g.pick("x");
        g.f(OpQm31Mul);
        g.read(e, QM31_LEN);
        g.pick("y");
        g.f(OpQm31Mul);
        g.read(f, QM31_LEN);
        g.f(OpQm31Add);
        g.f(OpQm31Sub);
        g.inv();
        g.read(a, QM31_LEN);
        g.pick("y");
        g.f(OpQm31Mul);
        g.read(b, QM31_LEN);
        g.f(OpQm31Add);
        g.read(d, QM31_LEN);
        g.take("weighted samples");
        g.f(OpQm31Mul);
        g.f(OpQm31Sub);
        g.f(OpQm31Mul);
        g.take("value");
        g.f(OpQm31Add);
        g.name("value");
    }
    for exponent in exponents {
        g.drop_slot(&power(exponent));
    }
    g.drop_slot("quotient scale");
    g.drop_slot("x");
    g.drop_slot("y");
}

fn fri(g: &mut G, layout: &RecordLayout, record: usize) {
    for layer in 0..LAYER_COUNT {
        g.take("point");
        if layer > 1 {
            g.dup();
            g.f(OpQm31Mul);
        }
        g.name("point");
        if layer == 0 {
            g.bit("query", 0);
            g.iff(|g| conjugate(g, "point"));
        } else {
            g.bit("query", layer as u32);
            g.iff(|g| {
                g.take("point");
                g.data(&ept([P - 1, 0]));
                g.f(OpQm31Mul);
                g.name("point");
            });
        }

        let witness = record + layout.fri_values[layer];
        g.bit("query", layer as u32);
        g.num(QM31_LEN as i64);
        g.op(OpMul, 2, Some(0));
        g.num(witness as i64);
        g.op(OpAdd, 2, Some(0));
        g.read_dyn(QM31_LEN);
        g.take("value");
        g.check(&format!("FRI layer {layer} selected coset value"));

        g.read(witness, QM31_LEN);
        g.name("even");
        g.read(witness + QM31_LEN, QM31_LEN);
        g.name("odd");
        g.pick("even");
        g.blake();
        g.pick("odd");
        g.blake();
        g.cat();
        g.blake();
        g.pick("query");
        g.num(1 << (layer + 1));
        g.op(OpDiv, 2, Some(0));
        merkle_path(g, record + layout.fri_paths[layer], LOG_EVAL_SIZE as usize - layer - 1);
        g.read(FRI_ROOTS + HASH_LEN * layer, HASH_LEN);
        g.check(&format!("FRI layer {layer} Merkle root"));

        g.pick("even");
        g.pick("odd");
        g.f(OpQm31Sub);
        g.pick("point");
        let coord = if layer == 0 { 4 } else { 0 };
        g.substr(coord, coord + 4);
        g.inv();
        g.f(OpQm31Mul);
        g.read(FRI_CHALLENGES + QM31_LEN * layer, QM31_LEN);
        g.f(OpQm31Mul);
        g.take("even");
        g.take("odd");
        g.f(OpQm31Add);
        g.f(OpQm31Add);
        g.name("value");
    }
    g.take("value");
    g.read(FINAL_VALUE, QM31_LEN);
    g.check("FRI final value");
    g.drop_slot("point");
    g.drop_slot("query");
}

fn assemble(width: usize, debug: bool) -> G {
    assert!((1..=QUERY_COUNT).contains(&width), "query batch width must fit the profile");
    assert_eq!(RECORD_START - SLOT_LEN, CONTEXT_LEN);
    let layout = record_layout();
    let mut g = G::new(debug, &[]);
    g.op(OpTxPayloadLen, 0, Some(0));
    g.num(payload_len(width) as i64);
    g.check_num("query payload length");
    read_first_slot(&mut g, width);
    // Emit a separate straight-line verifier for each record in the batch.
    for index in 0..width {
        if index + 1 == width {
            g.take("first_slot");
        } else {
            g.pick("first_slot");
        }
        if index != 0 {
            g.num(index as i64);
            g.op(OpAdd, 2, Some(0));
        }
        g.name("slot");

        let record = RECORD_START + RECORD_LEN * index;
        draw_query(&mut g);
        trace_openings(&mut g, &layout, record);
        deep_quotient(&mut g, &layout, record);
        fri(&mut g, &layout, record);
    }
    assert!(g.st.is_empty(), "unexpected retained stack values: {:?}", g.st);
    g.num(1);
    g
}

pub(super) fn build() -> Vec<u8> {
    build_batch(1)
}

/// The width is part of the redeem script. Its payload is the initial LE32
/// ordinal, the shared context, and exactly `width` consecutive openings.
pub(super) fn build_batch(width: usize) -> Vec<u8> {
    assemble(width, false).s
}

#[cfg(test)]
mod tests {
    use super::super::emitter::FAIL_BASE;
    use super::super::fixture::{Fixture, load_fixture};
    use super::*;
    use kaspa_consensus_core::{
        config::params::MAINNET_PARAMS,
        constants::MAX_TX_IN_SEQUENCE_NUM,
        hashing::sighash::SigHashReusedValuesUnsync,
        mass::{ComputeBudget, MassCalculator, SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT, ScriptUnits},
        subnets::SUBNETWORK_ID_NATIVE,
        tx::{
            ComputeCommit, MutableTransaction, PopulatedTransaction, Transaction, TransactionInput, TransactionOutpoint,
            TransactionOutput, UtxoEntry,
        },
    };
    use kaspa_txscript::{
        EngineCtx, TxScriptEngine, caches::Cache, parse_script, pay_to_script_hash_script, script_builder::ScriptBuilder,
    };
    use kaspa_txscript_errors::TxScriptError;

    fn execute(redeem: &[u8], payload: &[u8]) -> (Result<(), TxScriptError>, u64, MutableTransaction<Transaction>) {
        let script_public_key = pay_to_script_hash_script(redeem);
        let signature_script = ScriptBuilder::new().add_data(redeem).unwrap().drain();
        let input = TransactionInput::new_with_compute_budget(
            TransactionOutpoint::new([7; 32].into(), 0),
            signature_script,
            MAX_TX_IN_SEQUENCE_NUM,
            0,
        );
        let utxo = UtxoEntry::new(1_000_000_000, script_public_key.clone(), 0, false, None);
        let output = TransactionOutput { value: 990_000_000, script_public_key, covenant: None };
        let tx = Transaction::new(1, vec![input], vec![output], 0, SUBNETWORK_ID_NATIVE, 0, payload.to_owned());
        let mut populated = MutableTransaction::with_entries(tx, vec![utxo.clone()]);
        let (result, units) = {
            let cache = Cache::new(1);
            let reused = SigHashReusedValuesUnsync::new();
            let ctx = EngineCtx::new(&cache).with_reused(&reused);
            let verifiable = populated.as_verifiable();
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &verifiable,
                &populated.tx.inputs[0],
                0,
                &utxo,
                ctx,
                Default::default(),
                ScriptUnits(u64::MAX),
            );
            (vm.execute(), vm.used_script_units().0)
        };
        let budget = u16::try_from(units.div_ceil(SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT)).unwrap();
        populated.tx.inputs[0].compute_commit = ComputeCommit::ComputeBudget(ComputeBudget(budget));
        (result, units, populated)
    }

    fn batch_payload(fixture: &Fixture, first: usize, width: usize) -> Vec<u8> {
        let mut payload = Vec::with_capacity(payload_len(width));
        payload.extend((first as u32).to_le_bytes());
        payload.extend(&fixture.context);
        for record in &fixture.queries[first..first + width] {
            payload.extend(record);
        }
        assert_eq!(payload.len(), payload_len(width));
        payload
    }

    #[test]
    fn measures_real_query_batches_in_the_transaction_vm() {
        let fixture = load_fixture();
        let limits = MAINNET_PARAMS.block_mass_limits;
        let calculator = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        for width in [1, 7, 8, 9, 10] {
            let redeem = build_batch(width);
            for opcode in parse_script::<PopulatedTransaction<'_>, SigHashReusedValuesUnsync>(&redeem) {
                assert!(!(0xdf..=0xe1).contains(&opcode.unwrap().value()));
            }
            let mut max_units = 0;
            let mut max_compute = 0;
            let mut max_transient = 0;
            let mut signature_bytes = 0;
            // Include a draw-block boundary, an unaligned start, and the latest valid start.
            for first in [0, 7, QUERY_COUNT - width] {
                let payload = batch_payload(&fixture, first, width);
                let (result, units, tx) = execute(&redeem, &payload);
                assert_eq!(result, Ok(()), "valid batch width {width} from slot {first}");
                let mass = calculator.calc_non_contextual_masses(&tx.tx);
                max_units = max_units.max(units);
                max_compute = max_compute.max(mass.compute_mass);
                max_transient = max_transient.max(mass.transient_mass);
                signature_bytes = tx.tx.inputs[0].signature_script.len();
            }
            assert!(signature_bytes <= MAINNET_PARAMS.max_signature_script_len);
            assert!(max_compute <= limits.compute);
            let payload_bytes = payload_len(width);
            let redeem_bytes = redeem.len();
            println!(
                "standalone width {width}: redeem {redeem_bytes} B, signature {signature_bytes} B, payload {payload_bytes} B, max units {max_units}, compute {max_compute}, transient {max_transient} (limit {})",
                limits.transient
            );
        }
    }

    #[test]
    fn batch_rejects_bad_middle_and_last_records_and_invalid_ranges() {
        let fixture = load_fixture();
        let width = 8;
        let redeem = build_batch(width);
        let layout = record_layout();
        let payload = batch_payload(&fixture, 7, width);
        let (valid, valid_units, _) = execute(&redeem, &payload);
        assert_eq!(valid, Ok(()));

        for (index, field) in [(width / 2, layout.trace_paths[2]), (width - 1, layout.fri_paths[0])] {
            let mut altered = payload.clone();
            altered[RECORD_START + RECORD_LEN * index + field] ^= 1;
            assert!(execute(&redeem, &altered).0.is_err(), "altered record {index} passed");
        }

        let shorter = batch_payload(&fixture, 7, width - 1);
        let (short_result, short_units, _) = execute(&redeem, &shorter);
        assert!(short_result.is_err(), "the pinned width accepted a shorter batch");
        let longer = batch_payload(&fixture, 7, width + 1);
        assert!(execute(&redeem, &longer).0.is_err(), "the pinned width accepted a longer batch");
        let mut beyond_end = batch_payload(&fixture, QUERY_COUNT - width, width);
        let first = (QUERY_COUNT - width + 1) as u32;
        beyond_end[..SLOT_LEN].copy_from_slice(&first.to_le_bytes());
        let (result, units, _) = execute(&redeem, &beyond_end);
        assert!(result.is_err(), "batch extended beyond the final ordinal");
        assert!(units < valid_units && short_units < valid_units, "invalid headers should fail early");
    }

    #[test]
    fn checks_every_query_slot_in_the_transaction_vm() {
        let fixture = load_fixture();
        let redeem = build();
        let limits = MAINNET_PARAMS.block_mass_limits;
        let calculator = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        let mut max_script_units = 0;
        for (slot, record) in fixture.queries.iter().enumerate() {
            let mut payload = (slot as u32).to_le_bytes().to_vec();
            payload.extend_from_slice(&fixture.context);
            payload.extend_from_slice(record);
            let (result, units, tx) = execute(&redeem, &payload);
            if let Err(err) = result {
                let debug = assemble(1, true);
                let debug_result = execute(&debug.s, &payload).0;
                if let Err(TxScriptError::OutOfBoundsSubstring(start, _, _)) = debug_result
                    && start as i64 >= FAIL_BASE
                {
                    let check = &debug.checks[((start as i64 - FAIL_BASE) / 2) as usize];
                    panic!("valid query slot {slot} failed {check}: {err}");
                }
                panic!("valid query slot {slot}: {err}; diagnostic: {debug_result:?}");
            }
            max_script_units = max_script_units.max(units);
            let mass = calculator.calc_non_contextual_masses(&tx.tx);
            let storage = calculator.calc_contextual_masses(&tx.as_verifiable()).unwrap().storage_mass;
            let signature_bytes = tx.tx.inputs[0].signature_script.len();
            assert!(signature_bytes <= MAINNET_PARAMS.max_signature_script_len);
            assert!(mass.compute_mass <= limits.compute);
            assert!(mass.transient_mass <= limits.transient);
            assert!(storage <= limits.storage);
            if slot == 0 {
                println!(
                    "query kernel, first slot: redeem {} B, signature {signature_bytes} B, payload {} B, {units} script units, {mass}, storage {storage}",
                    redeem.len(),
                    payload.len()
                );
            }
        }
        println!("query kernel: {max_script_units} maximum script units across {QUERY_COUNT} slots");
    }

    #[test]
    fn rejects_incorrect_ordinal_openings_and_final_value() {
        let fixture = load_fixture();
        let redeem = build();
        let layout = record_layout();
        let mut payload = 0u32.to_le_bytes().to_vec();
        payload.extend(&fixture.context);
        payload.extend(&fixture.queries[0]);
        for (label, offset) in [
            ("ordinal", 0),
            ("trace leaf", RECORD_START + layout.leaves[1]),
            ("trace path", RECORD_START + layout.trace_paths[2]),
            ("FRI witness", RECORD_START + layout.fri_values[1]),
            ("FRI path", RECORD_START + layout.fri_paths[0]),
            ("final value", FINAL_VALUE),
        ] {
            payload[offset] ^= 1;
            assert!(execute(&redeem, &payload).0.is_err(), "incorrect {label} passed");
            payload[offset] ^= 1;
        }
        payload[0] = QUERY_COUNT as u8;
        assert!(execute(&redeem, &payload).0.is_err(), "out-of-range ordinal passed");
    }
}
