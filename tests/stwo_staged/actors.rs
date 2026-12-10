use std::collections::BTreeMap;

use argent::builder::{ArtifactValue, BuilderError, EntryCall, TxBuilder, TxContext, execute_input_with_covenants, state_with};
use argent_runtime::{args, state};
use blake2::{Blake2s256, Digest};
use kaspa_consensus_core::{
    Hash,
    tx::{CovenantBinding, Transaction},
};
use kaspa_txscript::opcodes::codes::OpTrue;

use super::{
    fixture::{CONTEXT_LEN, Fixture, PREFIX_LEN, QUERY_LEN},
    query::{build_batch, record_layout},
    setup,
    tx::{BRANCH_VALUE, COMPANION_VALUE, Coin, Companion, JOIN_VALUE, Ledger, TRANSACTION_FEE, TxMeasurement},
};

const PARTITIONS: [(u32, u32); 3] = [(0, 24), (24, 47), (47, 70)];
const GROUPS: [&str; 3] = ["spawn::left", "spawn::middle", "spawn::right"];
const SETUP_SIZE: usize = PREFIX_LEN + CONTEXT_LEN + 32;
const QUERY_HEADER: usize = 4 + CONTEXT_LEN;
const TAIL_WIDTH: usize = 7;
const FULL_WIDTH: usize = 8;

type State = BTreeMap<String, ArtifactValue>;

struct Branch {
    cursor: u32,
    end: u32,
    actor: Coin,
    companions: BTreeMap<usize, Coin>,
}

struct Session<'a> {
    builder: TxBuilder<'a>,
    fixture: &'a Fixture,
    transcript: [u8; 32],
    setup: Companion,
    queries: BTreeMap<usize, Companion>,
}

impl Session<'_> {
    fn query_verifier_hashes(&self) -> State {
        let (alternate, alternate_verifier_hash) = self
            .queries
            .iter()
            .find(|(width, _)| **width > FULL_WIDTH)
            .map_or((0, [0; 32]), |(&width, kernel)| (width as i64, kernel.redeem_script_hash()));
        state! {
            query7_verifier_hash: self.queries[&TAIL_WIDTH].redeem_script_hash(),
            query8_verifier_hash: self.queries[&FULL_WIDTH].redeem_script_hash(),
            alternate_batch_size: alternate,
            alternate_verifier_hash: alternate_verifier_hash,
        }
    }

    fn setup_state(&self) -> State {
        let mut state = self.query_verifier_hashes();
        state.extend(state! {
            preprocessed_root: self.fixture.root,
            output_digest: self.fixture.digest,
            setup_verifier_hash: self.setup.redeem_script_hash(),
        });
        state
    }

    fn query_state(&self, coordinator: Hash, cursor: u32, end: u32) -> State {
        let mut state = self.query_verifier_hashes();
        state.extend(state! {
            coordinator: coordinator,
            transcript: self.transcript,
            cursor: i64::from(cursor),
            end: i64::from(end),
        });
        state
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

    fn fork(&self, actor: &Coin, companion: &Coin, kernel: &Companion, payload: Vec<u8>) -> Result<Transaction, BuilderError> {
        let context = TxContext::new().payload(payload).actor_input(
            "Setup",
            self.setup_state(),
            EntryCall::new("fork"),
            actor.outpoint,
            actor.entry.clone(),
            0,
        );
        let mut context = kernel.spend(context, companion);
        for (group, (start, end)) in GROUPS.into_iter().zip(PARTITIONS) {
            context = context.actor_genesis_output(0, group, "Query", self.query_state(actor.covenant(), start, end), BRANCH_VALUE);
        }
        let context = context.actor_output(
            "Join",
            state_with(|state| self.join_state(GROUPS.map(|group| state.genesis_covenant_id(0, group).expect("spawn ID available")))),
            CovenantBinding::new(0, actor.covenant()),
            JOIN_VALUE,
        );
        self.builder.build(&context)
    }

    fn query_payload(&self, slot: u32, width: usize) -> Vec<u8> {
        let start = usize::try_from(slot).expect("slot fits usize");
        let mut payload = Vec::with_capacity(QUERY_HEADER + width * QUERY_LEN);
        payload.extend(slot.to_le_bytes());
        payload.extend_from_slice(&self.fixture.context);
        for record in &self.fixture.queries[start..start + width] {
            payload.extend_from_slice(record);
        }
        assert_eq!(payload.len(), QUERY_HEADER + width * QUERY_LEN);
        payload
    }

    fn advance(&self, coordinator: Hash, branch: &Branch, width: usize, payload: Vec<u8>) -> Result<Transaction, BuilderError> {
        self.advance_with_key(coordinator, branch, width, width, payload)
    }

    fn advance_with_key(
        &self,
        coordinator: Hash,
        branch: &Branch,
        width: usize,
        key_width: usize,
        payload: Vec<u8>,
    ) -> Result<Transaction, BuilderError> {
        let kernel = &self.queries[&key_width];
        let companion = &branch.companions[&key_width];
        let context = TxContext::new()
            .payload(payload)
            .actor_input(
                "Query",
                self.query_state(coordinator, branch.cursor, branch.end),
                EntryCall::new("advance").args(args![width as i64]),
                branch.actor.outpoint,
                branch.actor.entry.clone(),
                0,
            )
            .actor_output(
                "Query",
                self.query_state(coordinator, branch.cursor + width as u32, branch.end),
                CovenantBinding::new(0, branch.actor.covenant()),
                branch.actor.entry.amount - TRANSACTION_FEE,
            )
            .output(kernel.spk.clone(), None, companion.entry.amount);
        self.builder.build(&kernel.spend(context, companion))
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

struct Launch {
    setup_actor: Coin,
    setup_coin: Coin,
    impostor: Coin,
    companions: [BTreeMap<usize, Coin>; 3],
}

impl<'a> Session<'a> {
    fn new(artifact: &'a argent::artifact::Artifact, fixture: &'a Fixture, alternate_width: Option<usize>) -> Self {
        let queries = [TAIL_WIDTH, FULL_WIDTH]
            .into_iter()
            .chain(alternate_width)
            .map(|width| (width, Companion::new(build_batch(width))))
            .collect();
        Self {
            builder: TxBuilder::new(artifact).expect("valid actor artifact"),
            transcript: Blake2s256::digest(&fixture.context).into(),
            fixture,
            setup: Companion::new(setup::build()),
            queries,
        }
    }

    fn statement(&self) -> Vec<u8> {
        let proof = self.fixture;
        let statement = [proof.prefix.as_slice(), &proof.context, &proof.digest].concat();
        assert_eq!(statement.len(), SETUP_SIZE);
        statement
    }

    fn fund(&self, ledger: &mut Ledger, funding: &Companion) -> Launch {
        let setup_value = 3 * BRANCH_VALUE + JOIN_VALUE - COMPANION_VALUE + TRANSACTION_FEE;
        let companion_count = 3 * u64::try_from(self.queries.len()).expect("width count fits u64") + 1;
        let impostor_value = 2 * COMPANION_VALUE;
        let funding_value = setup_value + companion_count * COMPANION_VALUE + impostor_value + TRANSACTION_FEE;
        let seed = ledger.fund(funding.spk.clone(), funding_value);
        let mut launch = funding
            .spend(TxContext::new(), &seed)
            .actor_genesis_output(0, "launch::session", "Setup", self.setup_state(), setup_value)
            .output(self.setup.spk.clone(), None, COMPANION_VALUE);
        for _ in PARTITIONS {
            for kernel in self.queries.values() {
                launch = launch.output(kernel.spk.clone(), None, COMPANION_VALUE);
            }
        }
        launch = launch.output(funding.spk.clone(), None, impostor_value);
        let launch = self.builder.build(&launch).expect("fund the actors and width-specific companions");
        let mut coins = ledger.accept("fund", launch).into_iter();
        let setup_actor = coins.next().expect("setup actor");
        let setup_coin = coins.next().expect("setup companion");
        let companions =
            std::array::from_fn(|_| self.queries.keys().map(|&width| (width, coins.next().expect("query companion"))).collect());
        let impostor = coins.next().expect("funding for forged actor test");
        assert!(coins.next().is_none());
        Launch { setup_actor, setup_coin, impostor, companions }
    }

    fn fork_funded(&self, ledger: &mut Ledger, launch: &Launch, statement: Vec<u8>) -> (Coin, [Branch; 3]) {
        let fork = self.fork(&launch.setup_actor, &launch.setup_coin, &self.setup, statement).expect("authenticate setup and fork");
        let [left, middle, right, coordinator] = ledger.accept("setup/fork", fork).try_into().expect("fork outputs");
        assert_eq!(coordinator.covenant(), launch.setup_actor.covenant());
        let branches = [left, middle, right]
            .into_iter()
            .zip(PARTITIONS)
            .zip(&launch.companions)
            .map(|((actor, (cursor, end)), companions)| Branch { cursor, end, actor, companions: companions.clone() })
            .collect::<Vec<_>>()
            .try_into()
            .unwrap_or_else(|_| unreachable!("three query branches"));
        (coordinator, branches)
    }
}

fn compile_actors() -> argent::artifact::Artifact {
    let build_dir = tempfile::tempdir().expect("actor build directory");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/stwo_staged/verifier.ag");
    argent::build_file(source, build_dir.path()).expect("compile .ag actors to covenant scripts")
}

fn reject_input(result: Result<Transaction, BuilderError>, expected_input: usize, reason: &str) {
    match result {
        Err(BuilderError::InputScript { input_index, .. }) if input_index == expected_input => (),
        Err(err) => panic!("{reason}: expected VM rejection at input {expected_input}, got {err}"),
        Ok(_) => panic!("{reason}: accepted invalid transaction"),
    }
}

pub(super) fn measure_width(fixture: &Fixture, width: usize) -> Result<TxMeasurement, BuilderError> {
    let artifact = compile_actors();
    let session = Session::new(&artifact, fixture, (width > FULL_WIDTH).then_some(width));
    let funding = Companion::new(vec![OpTrue]);
    let mut ledger = Ledger::default();
    let launch = session.fund(&mut ledger, &funding);
    let (coordinator, branches) = session.fork_funded(&mut ledger, &launch, session.statement());
    // A seven-slot step starts on a 23-slot shard so that the remaining 16 can be completed.
    let branch = &branches[usize::from(width == TAIL_WIDTH)];
    let payload = session.query_payload(branch.cursor, width);
    if width > FULL_WIDTH {
        reject_input(
            session.advance_with_key(coordinator.covenant(), branch, width, FULL_WIDTH, payload.clone()),
            0,
            "wrong companion for authorized alternate width",
        );
    }
    let tx = session.advance(coordinator.covenant(), branch, width, payload)?;
    let (_, measurement) = ledger.accept_measured("query batch probe", tx);
    Ok(measurement)
}

pub(super) fn run(fixture: &Fixture) {
    let artifact = compile_actors();
    let session = Session::new(&artifact, fixture, None);
    let funding = Companion::new(vec![OpTrue]);
    let mut ledger = Ledger::default();
    let launch = session.fund(&mut ledger, &funding);
    let statement = session.statement();

    let mut wrong_statement = statement.clone();
    wrong_statement[SETUP_SIZE - 1] ^= 1;
    reject_input(session.fork(&launch.setup_actor, &launch.setup_coin, &session.setup, wrong_statement), 0, "altered output digest");
    let mut wrong_setup = statement.clone();
    wrong_setup[0] ^= 1;
    reject_input(session.fork(&launch.setup_actor, &launch.setup_coin, &session.setup, wrong_setup), 1, "altered setup witness");
    reject_input(session.fork(&launch.setup_actor, &launch.impostor, &funding, statement.clone()), 0, "substituted setup companion");

    let (coordinator, mut branches) = session.fork_funded(&mut ledger, &launch, statement);
    let coordinator_id = coordinator.covenant();
    let branch_ids = branches.each_ref().map(|branch| branch.actor.covenant());
    assert_ne!(branch_ids[0], branch_ids[1]);
    assert_ne!(branch_ids[1], branch_ids[2]);
    assert_ne!(branch_ids[0], branch_ids[2]);
    reject_input(session.join(&coordinator, branch_ids, &branches, session.receipt_state()), 0, "premature join");

    let first_batch = session.query_payload(0, FULL_WIDTH);
    let left = &branches[0];
    reject_input(session.advance(coordinator_id, left, FULL_WIDTH, session.query_payload(1, FULL_WIDTH)), 0, "skip a slot");
    reject_input(
        session.advance(coordinator_id, left, TAIL_WIDTH, session.query_payload(0, TAIL_WIDTH)),
        0,
        "strand a 17-slot remainder",
    );
    reject_input(session.advance_with_key(coordinator_id, left, 0, TAIL_WIDTH, Vec::new()), 0, "zero-sized batch");
    reject_input(
        session.advance_with_key(coordinator_id, left, 9, FULL_WIDTH, session.query_payload(0, 9)),
        0,
        "launch did not authorize width nine",
    );
    reject_input(session.advance_with_key(coordinator_id, left, FULL_WIDTH, TAIL_WIDTH, first_batch.clone()), 0, "wrong width key");

    let mut truncated = first_batch.clone();
    truncated.truncate(truncated.len() - QUERY_LEN);
    reject_input(session.advance(coordinator_id, left, FULL_WIDTH, truncated), 0, "truncated batch");
    let mut wrong_context = first_batch.clone();
    wrong_context[4] ^= 1;
    reject_input(session.advance(coordinator_id, left, FULL_WIDTH, wrong_context), 0, "altered query context");
    let mut reordered = first_batch.clone();
    let records = &mut reordered[QUERY_HEADER..];
    let (first, rest) = records.split_at_mut(QUERY_LEN);
    first.swap_with_slice(&mut rest[..QUERY_LEN]);
    reject_input(session.advance(coordinator_id, left, FULL_WIDTH, reordered), 1, "reordered records");

    let layout = record_layout();
    for (reason, relative_offset) in [
        ("altered middle opening", (FULL_WIDTH / 2) * QUERY_LEN + layout.trace_paths[1]),
        ("altered last opening", (FULL_WIDTH - 1) * QUERY_LEN + layout.fri_paths[0]),
    ] {
        let mut tampered = first_batch.clone();
        tampered[QUERY_HEADER + relative_offset] ^= 1;
        reject_input(session.advance(coordinator_id, left, FULL_WIDTH, tampered), 1, reason);
    }

    let mut batches = 0;
    // Each branch starts at its own ordinal and spends its own companion UTXOs.
    for _ in 0..3 {
        for branch in branches.iter_mut().rev() {
            let slot = branch.cursor;
            let width = FULL_WIDTH.min((branch.end - slot) as usize);
            if branch.end == 47 && width == TAIL_WIDTH {
                reject_input(
                    session.advance(coordinator_id, branch, FULL_WIDTH, session.query_payload(slot, FULL_WIDTH)),
                    0,
                    "batch crosses a shard boundary",
                );
            }
            let tx = session
                .advance(coordinator_id, branch, width, session.query_payload(slot, width))
                .unwrap_or_else(|err| panic!("batch starting at {slot} width {width} failed: {err}"));
            let [actor, companion] = ledger.accept("query", tx).try_into().expect("query outputs");
            assert_eq!(actor.covenant(), branch.actor.covenant());
            branch.actor = actor;
            branch.cursor += width as u32;
            branch.companions.insert(width, companion);
            batches += 1;
            if slot == 0 {
                reject_input(session.advance(coordinator_id, branch, width, first_batch.clone()), 0, "replayed batch");
            }
        }
    }
    assert_eq!(branches.each_ref().map(|branch| branch.cursor), [24, 47, 70]);
    assert_eq!(batches, 9);

    let mut wrong_receipt = session.receipt_state();
    wrong_receipt.insert("output_digest".to_string(), ArtifactValue::Bytes(vec![0; 32]));
    reject_input(session.join(&coordinator, branch_ids, &branches, wrong_receipt), 0, "changed receipt");
    let join = session.join(&coordinator, branch_ids, &branches, session.receipt_state()).expect("join exact completed shards");

    // An identical actor state launched by a different outpoint cannot stand in for a branch.
    let forged = funding.spend(TxContext::new(), &launch.impostor).actor_genesis_output(
        0,
        "launch::forged",
        "Query",
        session.query_state(coordinator_id, 24, 24),
        launch.impostor.entry.amount - TRANSACTION_FEE,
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

#[cfg(test)]
#[path = "fanout.rs"]
mod fanout;
