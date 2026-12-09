use argent::builder::BuilderError;
use kaspa_consensus_core::{config::params::MAINNET_PARAMS, constants::TRANSIENT_BYTE_TO_MASS_FACTOR};

use super::{
    actors::measure_width,
    fixture::{CONTEXT_LEN, QUERY_LEN, load_fixture},
};

#[test]
fn query_batch_width_boundary_measures_full_actor_transaction() {
    let fixture = load_fixture();
    let params = &MAINNET_PARAMS;
    let limits = params.block_mass_limits;
    let shared_payload_bytes = 4 + CONTEXT_LEN;
    let mut accepted = Vec::new();
    let mut oversized = Vec::new();

    println!(
        "width  payload  header saved  actor sig  verifier sig  tx bytes  compute  transient  storage  actor units  verifier units"
    );
    for width in 7..=10 {
        let payload_bytes = shared_payload_bytes + width * QUERY_LEN;
        let header_saved = (width - 1) * shared_payload_bytes;
        match measure_width(&fixture, width) {
            Ok(measured) => {
                let [actor_sig, verifier_sig] = measured.sigscript_bytes.as_slice() else {
                    panic!("width {width} must spend both the actor and companion inputs");
                };
                let [actor_units, verifier_units] = measured.input_units.as_slice() else {
                    panic!("width {width} must execute and meter both inputs");
                };
                assert_eq!(measured.payload_bytes, payload_bytes);
                assert_eq!(width * (shared_payload_bytes + QUERY_LEN) - measured.payload_bytes, header_saved);
                assert!(measured.estimated_bytes > (payload_bytes + *actor_sig + *verifier_sig) as u64);
                assert_eq!(measured.transient_mass, measured.estimated_bytes * TRANSIENT_BYTE_TO_MASS_FACTOR);
                assert!(measured.compute_mass <= limits.compute);
                assert!(measured.transient_mass <= limits.transient);
                assert!(measured.storage_mass <= limits.storage);
                assert!(measured.sigscript_bytes.iter().all(|&size| size <= params.max_signature_script_len));
                assert!(*actor_units > 0 && *verifier_units > 0);
                println!(
                    "{width:>5} {payload_bytes:>8} {header_saved:>13} {actor_sig:>10} {verifier_sig:>13} {:>9} {:>8} {:>10} {:>8} {actor_units:>12} {verifier_units:>15}",
                    measured.estimated_bytes, measured.compute_mass, measured.transient_mass, measured.storage_mass
                );
                accepted.push(width);
            }
            // The builder measures both valid scripts and commits their budgets before checking mass.
            Err(BuilderError::TransientMassLimitExceeded { transient_mass, limit }) => {
                assert_eq!(limit, limits.transient);
                assert!(transient_mass > limit && transient_mass.is_multiple_of(TRANSIENT_BYTE_TO_MASS_FACTOR));
                let estimated_bytes = transient_mass / TRANSIENT_BYTE_TO_MASS_FACTOR;
                println!(
                    "{width:>5} {payload_bytes:>8} {header_saved:>13} rejected at {estimated_bytes} estimated bytes, transient {transient_mass} > {limit}"
                );
                oversized.push(width);
            }
            Err(error) => panic!("width {width} did not reach the transient mass boundary: {error}"),
        }
    }

    assert_eq!(accepted, [7, 8]);
    assert_eq!(oversized, [9, 10]);
}
