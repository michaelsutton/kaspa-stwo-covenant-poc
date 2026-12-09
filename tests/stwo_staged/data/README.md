# Stwo Cairo recursion fixture

`recursion_proof_b1_q70.json` is the byte-for-byte proof fixture from Rusty Kaspa commit `72935bfc30252ab0d8cb557863a5f99cdcad65e0`. Its Git blob ID is `948dbcd81abe4d00bc78b88b9a47d6200da997f5`. [Rusty Kaspa PR #1195](https://github.com/kaspanet/rusty-kaspa/pull/1195)

`circuit_composition_ir.json` contains the fixture's `composition_ir` array. Setup compiles these gates into the fixed verifier script. The payload supplies the gate inputs, commitments, and nonces.

The upstream verifier takes `statement.preprocessed_root` and `statement.output_digest` as public inputs. Each is eight little-endian `u32` words. The root binds the preprocessed trace and combines with the circuit configuration to derive the circuit hash. The digest participates in the Fiat–Shamir transcript and the public LogUp relation. The upstream fixture provides the digest as an opaque public value. [Upstream verifier in the PR changes](https://github.com/kaspanet/rusty-kaspa/pull/1195/files)
