use std::{collections::BTreeMap, time::Instant};

use argent::builder::{ArtifactValue, BuilderError, EntryCall, TxBuilder, TxContext, execute_input_with_covenants, state_with};
use argent_runtime::state;
use blake2::{Blake2s256, Digest};
use kaspa_consensus_core::{
    Hash,
    hashing::sighash::SigHashReusedValuesUnsync,
    tx::{CovenantBinding, PopulatedTransaction, Transaction},
};
use kaspa_txscript::parse_script;

use super::{
    fixture::{CLAIMED_SUMS, CONTEXT_LEN, Fixture, OodsLayout, PREFIX_LEN, QUERY_LEN},
    query::record_layout,
    tx::{BRANCH_VALUE, Coin, FundingScript, JOIN_VALUE, Ledger, TEST_FUNDING_VALUE, TRANSACTION_FEE},
};

const PARTITIONS: [(u32, u32); 3] = [(0, 24), (24, 47), (47, 70)];
const GROUPS: [&str; 3] = ["spawn::left", "spawn::middle", "spawn::right"];
const SETUP_SIZE: usize = PREFIX_LEN + CONTEXT_LEN + 32;
const QUERY_SIZE: usize = 4 + CONTEXT_LEN + QUERY_LEN;

type State = BTreeMap<String, ArtifactValue>;

struct Branch {
    cursor: u32,
    end: u32,
    actor: Coin,
}

struct Session<'a> {
    builder: TxBuilder<'a>,
    fixture: &'a Fixture,
    transcript: [u8; 32],
}

impl Session<'_> {
    fn setup_state(&self) -> State {
        state! {
            preprocessed_root: self.fixture.root,
            output_digest: self.fixture.digest,
        }
    }

    fn query_state(&self, coordinator: Hash, cursor: u32, end: u32) -> State {
        state! {
            coordinator: coordinator,
            transcript: self.transcript,
            cursor: i64::from(cursor),
            end: i64::from(end),
        }
    }

    fn receipt_state(&self) -> State {
        state! {
            preprocessed_root: self.fixture.root,
            output_digest: self.fixture.digest,
            transcript: self.transcript,
        }
    }

    fn join_state(&self, [left, middle, right]: [Hash; 3]) -> State {
        let mut state = self.receipt_state();
        state.extend(state! { left_id: left, middle_id: middle, right_id: right });
        state
    }

    fn fork(&self, actor: &Coin, payload: Vec<u8>) -> Result<Transaction, BuilderError> {
        // The setup verifier must reject a bad context even when its successor states match that context.
        let transcript = Blake2s256::digest(&payload[PREFIX_LEN..PREFIX_LEN + CONTEXT_LEN]).to_vec();
        let with_transcript = |mut state: State| {
            state.insert("transcript".to_string(), ArtifactValue::Bytes(transcript.clone()));
            state
        };
        let mut context = TxContext::new().payload(payload).actor_input(
            "Setup",
            self.setup_state(),
            EntryCall::new("fork"),
            actor.outpoint,
            actor.entry.clone(),
            0,
        );
        for (group, (start, end)) in GROUPS.into_iter().zip(PARTITIONS) {
            let state = with_transcript(self.query_state(actor.covenant(), start, end));
            context = context.actor_genesis_output(0, group, "Query", state, BRANCH_VALUE);
        }
        let context = context.actor_output(
            "Join",
            state_with(|state| {
                let branch_ids = GROUPS.map(|group| state.genesis_covenant_id(0, group).expect("spawn ID available"));
                with_transcript(self.join_state(branch_ids))
            }),
            CovenantBinding::new(0, actor.covenant()),
            JOIN_VALUE,
        );
        self.builder.build(&context)
    }

    fn query_payload(&self, slot: u32) -> Vec<u8> {
        let payload = [
            slot.to_le_bytes().as_slice(),
            &self.fixture.context,
            &self.fixture.queries[usize::try_from(slot).expect("slot fits usize")],
        ]
        .concat();
        assert_eq!(payload.len(), QUERY_SIZE);
        payload
    }

    fn advance(&self, coordinator: Hash, branch: &Branch, payload: Vec<u8>) -> Result<Transaction, BuilderError> {
        let context = TxContext::new()
            .payload(payload)
            .actor_input(
                "Query",
                self.query_state(coordinator, branch.cursor, branch.end),
                EntryCall::new("advance"),
                branch.actor.outpoint,
                branch.actor.entry.clone(),
                0,
            )
            .actor_output(
                "Query",
                self.query_state(coordinator, branch.cursor + 1, branch.end),
                CovenantBinding::new(0, branch.actor.covenant()),
                branch.actor.entry.amount - TRANSACTION_FEE,
            );
        self.builder.build(&context)
    }

    fn join(&self, actor: &Coin, branch_ids: [Hash; 3], branches: &[Branch; 3], receipt: State) -> Result<Transaction, BuilderError> {
        let mut context = TxContext::new().actor_input(
            "Join",
            self.join_state(branch_ids),
            EntryCall::new("accept"),
            actor.outpoint,
            actor.entry.clone(),
            0,
        );
        let mut total = actor.entry.amount;
        for branch in branches {
            context = context.actor_input(
                "Query",
                self.query_state(actor.covenant(), branch.cursor, branch.end),
                EntryCall::new("finish"),
                branch.actor.outpoint,
                branch.actor.entry.clone(),
                0,
            );
            total += branch.actor.entry.amount;
        }
        self.builder.build(&context.actor_output(
            "Accepted",
            receipt,
            CovenantBinding::new(0, actor.covenant()),
            total - TRANSACTION_FEE,
        ))
    }
}

fn reject_input(result: Result<Transaction, BuilderError>, expected_input: usize, reason: &str) {
    assert!(
        matches!(&result, Err(BuilderError::InputScript { input_index, .. }) if *input_index == expected_input),
        "{reason}: expected VM rejection at input {expected_input}, got {result:?}"
    );
}

pub(super) fn run(fixture: &Fixture) {
    let build_dir = tempfile::tempdir().expect("actor build directory");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/stwo_staged/verifier.ag");
    let compile_started = Instant::now();
    let artifact = argent::build_file(source, build_dir.path()).expect("compile .ag actors to covenant scripts");
    println!("compiled actor artifact in {:.2?}", compile_started.elapsed());
    for (name, contract) in &artifact.sil_abi.contracts {
        let script = &contract.compiled.bytecode;
        println!("{name} actor redeem: {} bytes", script.len());
        for opcode in parse_script::<PopulatedTransaction<'_>, SigHashReusedValuesUnsync>(script) {
            let opcode = opcode.expect("compiled actor script parses").value();
            // The earlier draft used these three opcode slots for VM loops.
            assert!(!(0xdf..=0xe1).contains(&opcode), "{name} used a draft loop opcode");
        }
    }
    // Reuse the compiled and checked artifact across every transaction in the run.
    let session = Session {
        builder: TxBuilder::new(&artifact).expect("valid actor artifact"),
        transcript: Blake2s256::digest(&fixture.context).into(),
        fixture,
    };

    let mut ledger = Ledger::default();
    let funding = FundingScript::new();
    let setup_value = 3 * BRANCH_VALUE + JOIN_VALUE + TRANSACTION_FEE;
    let funding_value = setup_value + TEST_FUNDING_VALUE + TRANSACTION_FEE;
    let seed = ledger.fund(funding.spk.clone(), funding_value);
    let launch = funding
        .spend(TxContext::new(), &seed)
        .actor_genesis_output(0, "launch::session", "Setup", session.setup_state(), setup_value)
        .output(funding.spk.clone(), None, TEST_FUNDING_VALUE);
    let launch = session.builder.build(&launch).expect("fund the setup actor");
    let [setup_actor, impostor] = ledger.accept("fund", launch).try_into().expect("funding outputs");
    let statement = [fixture.prefix.as_slice(), &fixture.context, &fixture.digest].concat();
    assert_eq!(statement.len(), SETUP_SIZE);
    let offsets = OodsLayout::for_circuit();
    for (label, offset) in [
        ("altered output digest", SETUP_SIZE - 1),
        ("altered public LogUp sum", CLAIMED_SUMS),
        ("altered composition sample", offsets.trace[0]),
        ("altered DEEP context", PREFIX_LEN + 1168),
        ("altered FRI challenge context", PREFIX_LEN + 800),
    ] {
        let mut tampered = statement.clone();
        tampered[offset] ^= 1;
        reject_input(session.fork(&setup_actor, tampered), 0, label);
    }

    let fork = session.fork(&setup_actor, statement).expect("authenticate setup and fork");
    let [left, middle, right, coordinator] = ledger.accept("setup/fork", fork).try_into().expect("fork outputs");
    assert_eq!(coordinator.covenant(), setup_actor.covenant());
    let branch_ids = [left.covenant(), middle.covenant(), right.covenant()];
    assert_ne!(branch_ids[0], branch_ids[1]);
    assert_ne!(branch_ids[1], branch_ids[2]);
    assert_ne!(branch_ids[0], branch_ids[2]);
    let mut branches = std::array::from_fn(|index| Branch {
        cursor: PARTITIONS[index].0,
        end: PARTITIONS[index].1,
        actor: [&left, &middle, &right][index].clone(),
    });
    reject_input(session.join(&coordinator, branch_ids, &branches, session.receipt_state()), 0, "premature join");
    let coordinator_id = coordinator.covenant();
    let layout = record_layout();
    let record_start = 4 + CONTEXT_LEN;
    for (label, offset) in [
        ("altered query transcript", 4),
        ("altered trace authentication path", record_start + layout.trace_paths[2]),
        ("altered FRI witness", record_start + layout.fri_values[1]),
        ("altered FRI authentication path", record_start + layout.fri_paths[0]),
    ] {
        let mut tampered = session.query_payload(0);
        tampered[offset] ^= 1;
        reject_input(session.advance(coordinator_id, &branches[0], tampered), 0, label);
    }
    reject_input(session.advance(coordinator_id, &branches[0], session.query_payload(1)), 0, "skip to a later slot");

    // Independent covenant IDs keep each branch live while the other two advance.
    for _ in 0..24 {
        for branch in branches.iter_mut().rev() {
            if branch.cursor == branch.end {
                continue;
            }
            let slot = branch.cursor;
            let tx = session
                .advance(coordinator_id, branch, session.query_payload(slot))
                .unwrap_or_else(|err| panic!("query {slot} failed: {err}"));
            let [actor] = ledger.accept("query", tx).try_into().expect("one query output");
            assert_eq!(actor.covenant(), branch.actor.covenant());
            *branch = Branch { cursor: slot + 1, end: branch.end, actor };
            if slot == 0 {
                reject_input(session.advance(coordinator_id, branch, session.query_payload(slot)), 0, "replayed slot");
            }
        }
    }
    assert_eq!(branches.each_ref().map(|branch| branch.cursor), [24, 47, 70]);

    let mut wrong_receipt = session.receipt_state();
    wrong_receipt.insert("output_digest".to_string(), ArtifactValue::Bytes(vec![0; 32]));
    reject_input(session.join(&coordinator, branch_ids, &branches, wrong_receipt), 0, "changed receipt");
    let join =
        session.join(&coordinator, branch_ids, &branches, session.receipt_state()).expect("join exactly three completed shards");

    // An identical, separately minted actor state must fail the VM lineage check.
    let forged = funding.spend(TxContext::new(), &impostor).actor_genesis_output(
        0,
        "launch::forged",
        "Query",
        session.query_state(coordinator_id, 24, 24),
        impostor.entry.amount - TRANSACTION_FEE,
    );
    let [forged] = ledger
        .accept("test forgery", session.builder.build(&forged).expect("mint a lookalike shard"))
        .try_into()
        .expect("forgery output");
    let mut tampered_join = join.clone();
    tampered_join.inputs[1].previous_outpoint = forged.outpoint;
    let utxos = vec![coordinator.entry.clone(), forged.entry, branches[1].actor.entry.clone(), branches[2].actor.entry.clone()];
    assert!(execute_input_with_covenants(&tampered_join, utxos, 0).is_err(), "join accepted a lookalike from another covenant");

    let [receipt] = ledger.accept("join", join).try_into().expect("accepted receipt");
    assert_eq!(receipt.covenant(), coordinator_id);
    assert_eq!(
        receipt.entry.script_public_key,
        session.builder.script_public_key_for_actor("Accepted", session.receipt_state()).expect("expected receipt script")
    );
    ledger.report();
}
