#[path = "stwo_staged/actors.rs"]
mod actors;
#[path = "stwo_staged/batch_sweep.rs"]
mod batch_sweep;
#[path = "stwo_staged/emitter.rs"]
mod emitter;
#[path = "stwo_staged/fixture.rs"]
mod fixture;
#[path = "stwo_staged/query.rs"]
mod query;
#[path = "stwo_staged/setup.rs"]
mod setup;
#[path = "stwo_staged/tx.rs"]
mod tx;

#[test]
fn verifies_70_query_recursion_proof_through_argent_covenants() {
    let fixture = fixture::load_fixture();
    actors::run(&fixture);
}
