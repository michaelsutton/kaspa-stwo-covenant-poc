use std::collections::BTreeMap;

use argent::builder::{ArtifactValue, BuilderError, EntryCall, TxBuilder, TxContext, execute_input_with_covenants, state_with};
use argent_runtime::state;
use blake2::{Blake2s256, Digest};
use kaspa_consensus_core::{
    Hash,
    tx::{CovenantBinding, Transaction},
};
use kaspa_txscript::opcodes::codes::OpTrue;

use super::{
    fixture::{CONTEXT_LEN, Fixture, PREFIX_LEN, QUERY_LEN},
    tx::{BRANCH_VALUE, COMPANION_VALUE, Coin, Companion, JOIN_VALUE, Ledger, TRANSACTION_FEE},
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
    companion: Coin,
}

struct Session<'a> {
    builder: TxBuilder<'a>,
    fixture: &'a Fixture,
    transcript: [u8; 32],
    setup: Companion,
    query: Companion,
}

impl Session<'_> {
    fn setup_state(&self) -> State {
        state! {
            preprocessed_root: self.fixture.root,
            output_digest: self.fixture.digest,
            setup_verifier: self.setup.commitment(),
            query_verifier: self.query.commitment(),
        }
    }

    fn query_state(&self, coordinator: Hash, cursor: u32, end: u32) -> State {
        state! {
            coordinator: coordinator,
            transcript: self.transcript,
            verifier: self.query.commitment(),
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
            )
            .output(self.query.spk.clone(), None, branch.companion.entry.amount);
        self.builder.build(&self.query.spend(context, &branch.companion))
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

pub(super) fn run(fixture: &Fixture, setup_kernel: Vec<u8>, query_kernel: Vec<u8>) {
    let build_dir = tempfile::tempdir().expect("actor build directory");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/stwo_staged/verifier.ag");
    let artifact = argent::build_file(source, build_dir.path()).expect("compile .ag actors to covenant scripts");
    let setup = Companion::new(setup_kernel);
    let query = Companion::new(query_kernel);
    let session = Session {
        builder: TxBuilder::new(&artifact).expect("valid actor artifact"),
        transcript: Blake2s256::digest(&fixture.context).into(),
        fixture,
        setup,
        query,
    };

    let mut ledger = Ledger::default();
    let funding = Companion::new(vec![OpTrue]);
    let setup_value = 3 * BRANCH_VALUE + JOIN_VALUE - COMPANION_VALUE + TRANSACTION_FEE;
    let funding_value = setup_value + 6 * COMPANION_VALUE + TRANSACTION_FEE;
    let seed = ledger.fund(funding.spk.clone(), funding_value);
    let mut launch = funding
        .spend(TxContext::new(), &seed)
        .actor_genesis_output(0, "launch::session", "Setup", session.setup_state(), setup_value)
        .output(session.setup.spk.clone(), None, COMPANION_VALUE);
    for _ in PARTITIONS {
        launch = launch.output(session.query.spk.clone(), None, COMPANION_VALUE);
    }
    launch = launch.output(funding.spk.clone(), None, 2 * COMPANION_VALUE);
    let launch = session.builder.build(&launch).expect("fund the actor and its companion inputs");
    let [setup_actor, setup_coin, left_coin, middle_coin, right_coin, impostor] =
        ledger.accept("fund", launch).try_into().expect("funding outputs");
    let statement = [fixture.prefix.as_slice(), &fixture.context, &fixture.digest].concat();
    assert_eq!(statement.len(), SETUP_SIZE);
    let mut wrong_statement = statement.clone();
    wrong_statement[SETUP_SIZE - 1] ^= 1;
    reject_input(session.fork(&setup_actor, &setup_coin, &session.setup, wrong_statement), 0, "altered output digest");
    let mut wrong_setup = statement.clone();
    wrong_setup[0] ^= 1;
    reject_input(session.fork(&setup_actor, &setup_coin, &session.setup, wrong_setup), 1, "altered setup witness");
    reject_input(session.fork(&setup_actor, &impostor, &funding, statement.clone()), 0, "substituted companion script");

    let fork = session.fork(&setup_actor, &setup_coin, &session.setup, statement).expect("authenticate setup and fork");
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
        companion: [&left_coin, &middle_coin, &right_coin][index].clone(),
    });
    reject_input(session.join(&coordinator, branch_ids, &branches, session.receipt_state()), 0, "premature join");
    let coordinator_id = coordinator.covenant();
    let mut wrong_query = session.query_payload(0);
    wrong_query[QUERY_SIZE - 1] ^= 1;
    reject_input(session.advance(coordinator_id, &branches[0], wrong_query), 1, "altered query witness");
    let mut wrong_context = session.query_payload(0);
    wrong_context[4] ^= 1;
    reject_input(session.advance(coordinator_id, &branches[0], wrong_context), 0, "altered query transcript");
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
            let [actor, companion] = ledger.accept("query", tx).try_into().expect("query outputs");
            assert_eq!(actor.covenant(), branch.actor.covenant());
            *branch = Branch { cursor: slot + 1, end: branch.end, actor, companion };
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
