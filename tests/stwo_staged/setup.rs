use std::collections::HashMap;

use kaspa_txscript::opcodes::codes::*;
use serde_json::Value;

use super::emitter::{G, ONE, P, ZERO, e4, ept, eq_};
use super::fixture::{
    CLAIMED_SUMS, COMPOSITION_ROOT, CONTEXT_LEN, FRI_LAYERS, FRI_NONCE, FRI_POW_BITS, FRI_ROOTS, INTERACTION_NONCE,
    INTERACTION_POW_BITS, INTERACTION_ROOT, LAST_LAYER, OODS_LEN, OODS_NONCE, OODS_POW_BITS, OODS_START, OodsLayout, POW_PREFIX,
    PREFIX_LEN, TRACE_ROOT, circuit_config, fri_config, group_offsets,
};
use super::query::{COMPONENT_LOG_SIZES, GROUP_COUNT};

const GATE_RELATION_ID: u32 = 378353459;
const OUTPUT_START: u32 = 3;
const U_VAR_IDX: u32 = 2;
const OUTPUT_OFFSET: usize = PREFIX_LEN + CONTEXT_LEN;
const PAYLOAD_LEN: usize = OUTPUT_OFFSET + 32;

pub(super) fn build() -> Vec<u8> {
    assemble(false).s
}

fn assemble(debug: bool) -> G {
    let mut g = G::new(debug, &[]);
    let layout = OodsLayout::for_circuit();
    let mut channel = Channel::new(&mut g);

    g.op(OpTxPayloadLen, 0, Some(0));
    g.num(PAYLOAD_LEN as i64);
    g.check_num("setup payload length");
    g.read(PREFIX_LEN, 32);
    g.name("root");
    g.read(OUTPUT_OFFSET, 32);
    g.name("output");

    g.read(0, 16);
    channel.mix(&mut g);
    g.data(&fri_config());
    channel.mix(&mut g);
    g.pick("root");
    channel.mix(&mut g);
    g.data(&circuit_config());
    g.pick("root");
    g.cat();
    g.blake();
    channel.mix(&mut g);
    g.pick("output");
    channel.mix(&mut g);
    g.read(TRACE_ROOT, 32);
    channel.mix(&mut g);
    channel.pow(&mut g, INTERACTION_POW_BITS, INTERACTION_NONCE);
    channel.draw(&mut g);
    g.name("z");
    channel.draw(&mut g);
    g.name("alpha");
    verify_logup(&mut g);

    g.read(CLAIMED_SUMS, OODS_START - CLAIMED_SUMS);
    channel.mix(&mut g);
    g.read(INTERACTION_ROOT, 32);
    channel.mix(&mut g);
    channel.draw(&mut g);
    g.name("coeff");
    g.read(COMPOSITION_ROOT, 32);
    channel.mix(&mut g);
    channel.pow(&mut g, OODS_POW_BITS, OODS_NONCE);

    channel.draw(&mut g);
    oods_point(&mut g);
    g.read(OODS_START, OODS_LEN);
    channel.mix(&mut g);
    verify_composition(&mut g, &layout);

    channel.draw(&mut g);
    g.name("oqc");
    for layer in 0..FRI_LAYERS {
        g.read(FRI_ROOTS + 32 * layer, 32);
        channel.mix(&mut g);
        channel.draw(&mut g);
        g.name(&format!("fa{layer}"));
    }
    g.read(LAST_LAYER, 16);
    channel.mix(&mut g);
    channel.pow(&mut g, FRI_POW_BITS, FRI_NONCE);

    emit_quotients(&mut g, &layout);
    verify_context(&mut g);
    g
}

struct Channel {
    draws: u32,
}

impl Channel {
    fn new(g: &mut G) -> Self {
        g.data(&[0; 32]);
        g.name("D");
        Self { draws: 0 }
    }

    fn mix(&mut self, g: &mut G) {
        g.take("D");
        g.swap();
        g.cat();
        g.blake();
        g.name("D");
        self.draws = 0;
    }

    fn draw(&mut self, g: &mut G) {
        g.pick("D");
        let mut suffix = self.draws.to_le_bytes().to_vec();
        suffix.push(0);
        g.data(&suffix);
        g.cat();
        g.blake();
        g.name("H");
        self.draws += 1;
        // Each LE64 word reduces to low + 2 * high modulo the M31 prime.
        for i in 0..4 {
            for word in 2 * i..2 * i + 2 {
                g.pick("H");
                g.substr(4 * word, 4 * word + 4);
                g.data(&[0]);
                g.cat();
                if word % 2 == 1 {
                    g.dup();
                    g.op(OpAdd, 2, Some(0));
                    g.op(OpAdd, 2, Some(0));
                }
            }
            g.num(i64::from(P));
            g.op(OpMod, 2, Some(0));
            g.num(4);
            g.op(OpNum2Bin, 2, Some(4));
            if i > 0 {
                g.cat();
            }
        }
        g.drop_slot("H");
    }

    fn pow(&mut self, g: &mut G, bits: u32, nonce: usize) {
        g.data(&POW_PREFIX.to_le_bytes());
        g.pick("D");
        g.cat();
        g.data(&bits.to_le_bytes());
        g.cat();
        g.blake();
        g.read(nonce, 8);
        g.cat();
        g.blake();
        g.substr(0, 4);
        g.data(&[0]);
        g.cat();
        g.num(1i64 << bits);
        g.op(OpMod, 2, Some(0));
        g.num(0);
        g.check_num("proof of work");
        g.read(nonce, 8);
        self.mix(g);
    }
}

fn verify_logup(g: &mut G) {
    g.pick("alpha");
    g.dup();
    g.f(OpQm31Mul);
    g.name("a2");
    g.pick("a2");
    g.pick("alpha");
    g.f(OpQm31Mul);
    g.name("a3");
    g.data(&eq_(ZERO));
    g.name("sum");
    for i in 0..9usize {
        g.data(&e4(GATE_RELATION_ID));
        g.pick("alpha");
        g.data(&e4(if i < 8 { OUTPUT_START + i as u32 } else { U_VAR_IDX }));
        g.f(OpQm31Mul);
        g.f(OpQm31Add);
        if i < 8 {
            for (half, power) in [(0, "a2"), (2, "a3")] {
                g.pick("output");
                g.substr(4 * i + half, 4 * i + half + 2);
                g.data(&[0, 0]);
                g.cat();
                g.pick(power);
                g.f(OpQm31Mul);
                g.f(OpQm31Add);
            }
        } else {
            g.pick("a3");
            g.pick("alpha");
            g.f(OpQm31Mul);
            g.f(OpQm31Add);
        }
        g.pick("z");
        g.f(OpQm31Sub);
        g.inv();
        g.take("sum");
        g.f(OpQm31Add);
        g.name("sum");
    }
    for component in 0..COMPONENT_LOG_SIZES.len() {
        g.take("sum");
        g.read(CLAIMED_SUMS + 16 * component, 16);
        g.f(OpQm31Add);
        g.name("sum");
    }
    g.take("sum");
    g.data(&eq_(ZERO));
    g.check("LogUp public output sum");
    g.drop_slot("a2");
    g.drop_slot("a3");
}

fn oods_point(g: &mut G) {
    g.name("t");
    g.pick("t");
    g.dup();
    g.f(OpQm31Mul);
    g.name("t2");
    g.pick("t2");
    g.data(&eq_(ONE));
    g.f(OpQm31Add);
    g.inv();
    g.name("den_inv");
    g.data(&eq_(ONE));
    g.take("t2");
    g.f(OpQm31Sub);
    g.pick("den_inv");
    g.f(OpQm31Mul);
    g.name("px");
    g.pick("t");
    g.take("t");
    g.f(OpQm31Add);
    g.take("den_inv");
    g.f(OpQm31Mul);
    g.name("py");
}

fn verify_composition(g: &mut G, layout: &OodsLayout) {
    // The verifier uses the fixed recursion circuit IR. No gates or offsets are read from the payload.
    let ir: Vec<Value> = serde_json::from_str(include_str!("data/circuit_composition_ir.json")).expect("recursion circuit IR");
    let mut last_use = HashMap::new();
    for (i, instruction) in ir.iter().enumerate() {
        for side in ["a", "b"] {
            if let Some(id) = instruction[side]["d"].as_u64() {
                last_use.insert(id, i);
            }
        }
    }
    let operand = |g: &mut G, r: &Value, i: usize, keep: bool| {
        if let Some(id) = r["d"].as_u64() {
            let name = format!("v{id}");
            if last_use[&id] == i && !keep {
                g.take(&name);
            } else {
                g.pick(&name);
            }
        } else if let Some(constant) = r.get("c") {
            let constant: [u32; 4] = serde_json::from_value(constant.clone()).expect("QM31 constant");
            if constant[1..] == [0; 3] {
                g.data(&e4(constant[0]));
            } else if constant[2..] == [0; 2] {
                g.data(&ept([constant[0], constant[1]]));
            } else {
                g.data(&eq_(constant));
            }
        } else {
            let name = r["i"].as_str().expect("IR input");
            let index = r["k"].as_u64().expect("IR input index") as usize;
            match name {
                "pre" => g.read(layout.pre[index], 16),
                "trace" => g.read(layout.trace[index], 16),
                "int" => g.read(layout.interaction[index], 16),
                "intp" => g.read(layout.previous[index].expect("previous interaction offset"), 16),
                "comp" => g.read(layout.composition[index], 16),
                "cs" => g.read(CLAIMED_SUMS + 16 * index, 16),
                _ => g.pick(name),
            }
        }
    };
    for (i, instruction) in ir.iter().enumerate() {
        let kind = instruction["op"].as_str().expect("IR opcode");
        if kind == "hint" {
            let id = &instruction["o"];
            let (inverse_of, product) = ir[i..]
                .iter()
                .find_map(|gate| {
                    if gate["op"] != "mul" {
                        return None;
                    }
                    for (side, other) in [("a", "b"), ("b", "a")] {
                        if gate[side]["d"] == *id {
                            return Some((&gate[other], &gate["o"]));
                        }
                    }
                    None
                })
                .expect("inverse hint must have a multiplication gate");
            let one = serde_json::json!({"c": ONE});
            assert!(ir.iter().any(|gate| {
                gate["op"] == "eq"
                    && ((gate["a"]["d"] == *product && gate["b"] == one) || (gate["b"]["d"] == *product && gate["a"] == one))
            }));
            operand(g, inverse_of, i, true);
            g.inv();
            g.name(&format!("v{id}"));
            continue;
        }
        let same = instruction["a"]["d"].is_u64() && instruction["a"]["d"] == instruction["b"]["d"];
        operand(g, &instruction["a"], i, same);
        if kind == "eq" {
            g.widen();
            operand(g, &instruction["b"], i, false);
            g.widen();
            g.check("composition gate equality");
        } else {
            operand(g, &instruction["b"], i, false);
            g.f(match kind {
                "add" => OpQm31Add,
                "sub" => OpQm31Sub,
                "mul" => OpQm31Mul,
                _ => panic!("unknown composition gate {kind}"),
            });
            g.name(&format!("v{}", instruction["o"]));
        }
    }
    let dead: Vec<_> = g.st.iter().filter_map(|slot| slot.name.clone()).filter(|name| name.starts_with('v')).collect();
    for name in dead {
        g.drop_slot(&name);
    }
}

fn imaginary_coefficients(g: &mut G, src: &str) {
    g.data(&[0; 8]);
    g.pick(src);
    g.substr(8, 16);
    g.cat();
}

fn emit_quotients(g: &mut G, layout: &OodsLayout) {
    for (group, [cx, cy]) in group_offsets().into_iter().enumerate() {
        let gx = format!("gx{group}");
        let gy = format!("gy{group}");
        if [cx, cy] == [1, 0] {
            g.pick("px");
            g.name(&gx);
            g.pick("py");
            g.name(&gy);
        } else {
            g.pick("px");
            g.data(&e4(cx));
            g.f(OpQm31Mul);
            g.pick("py");
            g.data(&e4(cy));
            g.f(OpQm31Mul);
            g.f(OpQm31Sub);
            g.name(&gx);
            g.pick("px");
            g.data(&e4(cy));
            g.f(OpQm31Mul);
            g.pick("py");
            g.data(&e4(cx));
            g.f(OpQm31Mul);
            g.f(OpQm31Add);
            g.name(&gy);
        }
        let d = format!("d{group}");
        let e = format!("e{group}");
        imaginary_coefficients(g, &gy);
        g.name(&d);
        imaginary_coefficients(g, &gx);
        g.name(&e);
        g.pick(&d);
        g.take(&gx);
        g.f(OpQm31Mul);
        g.pick(&e);
        g.pick(&gy);
        g.f(OpQm31Mul);
        g.f(OpQm31Sub);
        g.name(&format!("f{group}"));
        g.data(&eq_(ZERO));
        g.name(&format!("a{group}"));
        g.data(&eq_(ZERO));
        g.name(&format!("mv{group}"));
    }

    g.data(&eq_([0, 0, P - 2, 0]));
    g.name("p");
    for (i, &(group, offset)) in layout.responses.iter().enumerate() {
        if i > 0 {
            g.take("p");
            g.pick("oqc");
            g.f(OpQm31Mul);
            g.name("p");
        }
        g.read(offset, 16);
        g.name("v");
        let a = format!("a{group}");
        let weighted = format!("mv{group}");
        g.take(&a);
        imaginary_coefficients(g, "v");
        g.pick("p");
        g.f(OpQm31Mul);
        g.f(OpQm31Add);
        g.name(&a);
        g.take(&weighted);
        g.take("v");
        g.pick("p");
        g.f(OpQm31Mul);
        g.f(OpQm31Add);
        g.name(&weighted);
    }
    g.drop_slot("p");

    g.data(&eq_(ONE));
    for group in 0..GROUP_COUNT {
        g.pick(&format!("d{group}"));
        g.f(OpQm31Mul);
    }
    // An inverse exists only if every group denominator coefficient is nonzero.
    g.inv();
    g.op(OpDrop, 1, None);
    for group in 0..GROUP_COUNT {
        g.pick(&format!("d{group}"));
        g.take(&format!("mv{group}"));
        g.f(OpQm31Mul);
        g.pick(&format!("a{group}"));
        g.take(&format!("gy{group}"));
        g.f(OpQm31Mul);
        g.f(OpQm31Sub);
        g.name(&format!("b{group}"));
    }
    for unused in ["px", "py", "coeff", "z", "alpha", "output"] {
        g.drop_slot(unused);
    }
}

fn verify_context(g: &mut G) {
    g.take("root");
    g.read(TRACE_ROOT, 96);
    g.cat();
    g.read(FRI_ROOTS, 32 * FRI_LAYERS);
    g.cat();
    for layer in 0..FRI_LAYERS {
        g.take(&format!("fa{layer}"));
        g.cat();
    }
    g.read(LAST_LAYER, 16);
    g.cat();
    g.take("oqc");
    g.cat();
    for group in 0..GROUP_COUNT {
        for field in ["a", "b", "d", "e", "f"] {
            g.take(&format!("{field}{group}"));
            g.cat();
        }
    }
    g.take("D");
    g.cat();
    assert_eq!(g.top().width, CONTEXT_LEN);
    g.read(PREFIX_LEN, CONTEXT_LEN);
    g.check("derived common context");
    assert!(g.st.is_empty());
    g.num(1);
}

#[cfg(test)]
mod tests {
    use kaspa_consensus_core::{
        hashing::sighash::SigHashReusedValuesUnsync,
        mass::ScriptUnits,
        subnets::SUBNETWORK_ID_NATIVE,
        tx::{PopulatedTransaction, Transaction, TransactionId, TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry},
    };
    use kaspa_txscript::{EngineCtx, TxScriptEngine, caches::Cache, pay_to_script_hash_script, pay_to_script_hash_signature_script};
    use kaspa_txscript_errors::TxScriptError;

    use super::*;
    use crate::{emitter::FAIL_BASE, fixture::load_fixture};

    fn run(script: &[u8], payload: Vec<u8>) -> Result<(), TxScriptError> {
        let spk = pay_to_script_hash_script(script);
        let sig_script = pay_to_script_hash_signature_script(script.to_vec(), Vec::new()).expect("push setup redeem script");
        let utxo = UtxoEntry::new(1_000_000_000, spk.clone(), 0, false, None);
        let outpoint = TransactionOutpoint::new(TransactionId::from_bytes([7; 32]), 0);
        let input = TransactionInput::new(outpoint, sig_script, 0, 0);
        let output = TransactionOutput { value: 999_000_000, script_public_key: spk, covenant: None };
        let tx = Transaction::new(1, vec![input], vec![output], 0, SUBNETWORK_ID_NATIVE, 0, payload);
        let cache = Cache::new(10_000);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache).with_reused(&reused);
        let populated = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
        TxScriptEngine::from_transaction_input_with_script_units_limit(
            &populated,
            &tx.inputs[0],
            0,
            &utxo,
            ctx,
            Default::default(),
            ScriptUnits(u64::MAX),
        )
        .execute()
    }

    #[test]
    fn setup_authenticates_proof_statement_and_derived_context() {
        let fixture = load_fixture();
        let payload = [&fixture.prefix[..], &fixture.context, &fixture.digest].concat();
        assert_eq!(payload.len(), PAYLOAD_LEN);
        assert_eq!(&payload[PREFIX_LEN..PREFIX_LEN + 32], &fixture.root);
        run(&build(), payload.clone()).expect("real proof setup");
        let debug = assemble(true);
        let trace_at_oods = OodsLayout::for_circuit().trace[0];
        for (offset, label) in [
            (INTERACTION_NONCE, "proof of work"),
            (CLAIMED_SUMS, "LogUp public output sum"),
            (trace_at_oods, "composition gate equality"),
            (LAST_LAYER, "proof of work"),
            (PREFIX_LEN, "proof of work"),
            (PREFIX_LEN + 32, "derived common context"),
            (PREFIX_LEN + 128, "derived common context"),
            (PREFIX_LEN + 800, "derived common context"),
            (PREFIX_LEN + 1152, "derived common context"),
            (OUTPUT_OFFSET - 1, "derived common context"),
            (OUTPUT_OFFSET, "proof of work"),
        ] {
            let mut tampered = payload.clone();
            tampered[offset] ^= 1;
            match run(&debug.s, tampered) {
                Err(TxScriptError::OutOfBoundsSubstring(start, _, _)) if start as i64 >= FAIL_BASE => {
                    assert_eq!(debug.checks[((start as i64 - FAIL_BASE) / 2) as usize], label, "offset {offset}");
                }
                result => panic!("offset {offset} must fail {label}, got {result:?}"),
            }
        }
    }
}
