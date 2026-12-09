# Straight-line STWO verifier in Argent

Run the 70-query Cairo recursion fixture through the Argent actors and patched
Kaspa VM.

```sh
cargo test --locked --test stwo_staged -- --nocapture
```

[argentc](../../README.md#quick-start) compiles [verifier.ag](verifier.ag) and
its setup and query modules once for the entire run. The checked-in Argent
modules spell out every verifier step. The profile generators expand the
fixed schedules when writing source, and the emitted scripts use ordinary
branches and the BLAKE2s and QM31 opcodes.

- `Setup.fork` spends one input. It pins the preprocessed root and output
  digest, verifies the setup payload, and commits the derived query context
  into newly spawned `Query` actors for `[0, 24)`, `[24, 47)`, and `[47, 70)`.
- Each `Query.advance` spends one branch input. It checks the next slot and
  context hash, verifies the query opening and fold, and advances that branch.
- `Join.accept` checks the three exact forked covenant IDs, their completed
  ranges, and their shared coordinator and context. It creates the `Accepted`
  receipt on the coordinator's original covenant ID. A receipt consumer
  authenticates this ID from the funding transaction.

The integration test also rejects malformed public LogUp, composition, DEEP
and FRI inputs, altered authentication paths, skipped and replayed slots,
premature joins, lookalike branches, and forged receipts.

## Measurement scope

The harness starts with one seeded funding UTXO and follows the resulting
outpoints in an in-process ledger. It validates the scripts against the
committed input budgets and checks mainnet-parameter mass limits and relay-fee
policy. The 0.5 KAS test fee per transaction is a fixed harness choice.

The companion-script baseline is Argent commit `7e338cb`. Both runs use the
same proof fixture, branch ranges, patched VM, and fee choice. The baseline
places its 34,099-byte setup kernel and 15,096-byte query kernel in second P2SH
inputs. The two-input VM unit counts include both actors and kernels. The direct
variant executes both verifiers inside the actor scripts. Node relay and
inclusion require network funding and a node with the same draft opcodes.

| Stage | Path | Max estimated bytes | Max signature bytes | Max compute | Max transient | Max storage | Max VM units |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Fund | Companion | 502 | 2 | 2,722 | 2,008 | 45,503 | 35 |
| Fund | Direct | 290 | 2 | 1,030 | 1,160 | 5,487 | 35 |
| Setup and fork | Companion | 46,516 | 36,886 | 52,196 | 186,064 | 24,560 | 423,798 |
| Setup and fork | Direct | 92,235 | 82,659 | 105,415 | 368,940 | 25,360 | 1,176,663 |
| Query | Companion | 30,179 | 15,437 | 32,419 | 120,716 | 7,767 | 169,112 |
| Query | Direct | 42,601 | 27,966 | 46,771 | 170,404 | 295 | 384,835 |
| Join | Companion | 3,195 | 2,798 | 3,665 | 12,780 | 0 | 15,484 |
| Join | Direct | 85,930 | 85,533 | 93,700 | 343,720 | 0 | 761,394 |

Each run completes 73 protocol transactions, including funding, and pays 36.5
KAS in the harness. The direct Setup and Query redeem scripts are 53,448 and
27,958 bytes. The corresponding actor scripts in the companion run are 1,091
and 330 bytes, alongside their separate verifier kernels.

| Protocol total | Companion | Direct |
| --- | ---: | ---: |
| Estimated serialized bytes | 2,162,743 | 3,160,525 |
| Compute mass | 2,327,913 | 3,474,115 |
| Transient mass | 8,650,972 | 12,642,100 |
| VM script units | 12,254,015 | 28,845,200 |
