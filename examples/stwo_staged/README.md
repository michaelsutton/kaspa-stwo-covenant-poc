# Batched staged Stwo verifier

Run the 70-query Cairo recursion fixture through the Argent covenants and the
patched Kaspa VM.

```sh
cargo test --locked --test stwo_staged -- --nocapture
```

The setup companion verifies the proof prefix, binds the public statement, and
derives the 2,240-byte query context. `Setup.fork` commits its digest and the
query verifier redeem-script hashes into three independent Query covenants.
Setup and Query store 32-byte BLAKE2b-256 hashes and reconstruct canonical
37-byte P2SH script public keys with Argent's `ScriptPubKeyP2SH` constructor.
Each actor compares the complete key with `tx.inputs[1].scriptPubKey`.
`Query.advance` selects the hash for its batch width and checks the exact next
slot. The companion validates every consecutive record in the batch.

The payload contains the 4-byte little-endian first slot, the shared context,
and one 12,156-byte record per query. Each additional record avoids repeating
2,244 bytes of context and slot data. The companions are generated as
straight-line scripts for a fixed batch width and have separate script keys.

The branch ranges are `[0, 24)`, `[24, 47)`, and `[47, 70)`. The staged run uses
`8 + 8 + 8`, `8 + 8 + 7`, and `8 + 8 + 7`. The width-seven companion handles
the tails without padding the witness or letting either branch skip a slot.
Every branch advances in three transactions. `Join.accept` requires all three
completed forked covenants and publishes the statement and context in an
`Accepted` receipt on the session covenant ID.

## Batch limits

The standalone sweep executes genuine query batches in a P2SH transaction.
The full transaction sweep adds the funded Query actor input and the outputs
that continue the actor and companion. Masses are measured with the patched
workspace's `MAINNET_PARAMS`. The transient cap of 1,000,000 corresponds to
250,000 estimated serialized bytes. The compute and storage caps are 500,000
each, and the signature-script limit is 250,000 bytes per input.

| Queries | Payload bytes | Verifier redeem bytes | Standalone transient mass | Full transaction bytes | Full transient mass | Result |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 7 | 87,336 | 112,259 | 799,204 | 200,517 | 802,068 | Accepted |
| 8 | 99,492 | 128,904 | 914,408 | 229,318 | 917,272 | Accepted |
| 9 | 111,648 | 145,549 | 1,029,612 | 258,119 | 1,032,476 | Transient mass exceeded |
| 10 | 123,804 | 162,194 | 1,144,816 | 286,920 | 1,147,680 | Transient mass exceeded |

The full transaction adds 716 estimated bytes, including a 575-byte actor
signature script. Both inputs pass VM execution before the builder rejects
widths nine and ten for exceeding transient mass. The width-eight transaction
uses 242,958 compute mass and 7,767 storage mass, with 20,682 estimated bytes
remaining before the transient cap.

Across nine batches the shared context and first-slot encoding save 136,884
payload bytes compared with 70 individual payloads. The seven width-eight
and two width-seven verifier signature scripts total 1,126,891 bytes, an
increase of 69,961 bytes over 70 single-query verifier signature scripts.
The unrolled kernels use wider serialized offsets in later records.

| Honest proof run | Query transactions | Total transactions | Total estimated bytes | Total compute mass | Total transient mass | Fixed test fees |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Single-query baseline (`single-query` tag) | 70 | 73 | 2,162,743 | 2,327,913 | 8,650,972 | 36.5 KAS |
| Batched companions (`batched` tag) | 9 | 12 | 2,058,919 | 2,188,059 | 8,235,676 | 6 KAS |
| Batched companions with redeem-script hashes (`main`) | 9 | 12 | 2,058,789 | 2,187,929 | 8,235,156 | 6 KAS |

The local ledger follows funded outpoints and checks value conservation,
spent and recreated companions, committed VM budgets, consensus mass limits,
P2SH signature-op policy, and the default relay fee floor. It uses the draft
opcodes and a synthetic funding UTXO. The receipt is for this fixture's public
statement. Application-specific receipt consumption and network relay are
outside the fixture run.
