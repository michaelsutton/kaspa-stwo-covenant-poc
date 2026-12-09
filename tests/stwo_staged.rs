#[path = "stwo_staged/actors.rs"]
mod actors;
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
    let setup_kernel = setup::build();
    let query_kernel = query::build();
    println!("setup redeem script: {} bytes, query redeem script: {} bytes", setup_kernel.len(), query_kernel.len());
    actors::run(&fixture, setup_kernel, query_kernel);
}
