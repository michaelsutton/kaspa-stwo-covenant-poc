# Staged STWO verifier

Run the recursion proof fixture through transactions built from the Argent actors
and verified in the patched Kaspa VM.

```sh
cargo test --locked --test stwo_staged -- --nocapture
```

The funding transaction creates one `Setup` covenant and four companion P2SH
UTXOs. `Setup.fork` matches the setup companion's full script public key and
checks the preprocessed root and output digest in the transaction payload. The setup
companion authenticates the proof prefix and derives the transcript context from
that same payload. The fork puts the context digest and the query companion's
script public key in each `Query` state. Each branch receives a distinct
covenant ID that `Join` stores.

The three query branches cover `[0, 24)`, `[24, 47)`, and `[47, 70)`. Each
`Query.advance` requires the exact next `u32` slot, the same context digest,
and the query companion input. That input verifies the query record in the
same transaction payload. Each query transaction recreates its branch's
companion UTXO. This lets the three branches advance independently.

`Join.accept` checks that the exact three forked covenants participate, that
their ranges are complete, and that they share the coordinator and context.
It publishes the `Accepted` receipt on the coordinator's original covenant ID,
committing to the exact preprocessed root, output digest, and context. A receipt consumer
must know the trusted session covenant ID from its funding transaction. The
launch pins the two verifier script keys for that session.

The test spends one seeded funding UTXO into a local ledger and follows the
resulting outpoints. It runs each populated transaction against the VM's
committed input budgets. The harness checks value conservation, consensus
mass limits, P2SH script class and signature-op policy, and the default relay
fee floor. Measurements use the sibling VM's draft opcodes and mainnet
parameter constants, with one synthetic funding UTXO. Node relay and block
inclusion would require network funding and a node running the same opcodes.
The receipt is for the 70-query Cairo recursion fixture. An application
integration supplies its own proof, statement, and receipt-consumption rule.

| Stage | Transactions | Max estimated bytes | Max compute mass | Max transient mass | Max storage mass |
| --- | ---: | ---: | ---: | ---: | ---: |
| Funding | 1 | 502 | 2,722 | 2,008 | 45,503 |
| Setup and fork | 1 | 46,516 | 52,196 | 186,064 | 24,560 |
| Query | 70 | 30,179 | 32,419 | 120,716 | 7,767 |
| Join | 1 | 3,195 | 3,665 | 12,780 | 0 |

The 73 successful protocol transactions total 2,162,743 estimated serialized
bytes, 2,327,913 compute mass, and 8,650,972 transient mass. The setup and query
redeem scripts are 34,099 and 15,096 bytes. The test pays a fixed 0.5 KAS fee per
transaction, for a protocol total of 36.5 KAS. It also exercises rejection of
altered data, skipped and replayed slots, early joins, and forged lineage and
receipts.
