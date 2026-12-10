# Stwo verification in Kaspa covenants

The measured 18-lane layout verifies 70 Cairo recursion Circle STARK openings
in Kaspa covenants. Argent defines the actors, state transitions, and lineage.
P2SH companions run the cryptographic checks using draft BLAKE2s and QM31 opcodes.

```mermaid
---
config:
  flowchart:
    rankSpacing: 24
    nodeSpacing: 22
    padding: 10
    subGraphTitleMargin:
      top: 4
      bottom: 40
---
flowchart LR
    F[Fund] --> S["Setup & fork"]
    subgraph Q["18 parallel txs,<br/>3/4 queries each"]
        Q1["Verify query batch 1"]
        QN["…"]
        Q18["Verify query batch 18"]
    end
    S --> Q1 --> J[Join]
    S --> QN --> J
    S --> Q18 --> J
    S -->|Coordinator UTXO| J
    J --> A[Accepted receipt UTXO]
```

In one query round, 16 transactions verify four queries each and two verify
three. Funding, setup fork, and join bring the local run to 21 transactions.

## Parallelism

The fork gives each lane its own actor output. Each query transaction spends
that output and its own companion UTXO, so the sibling spends can proceed
once the fork and authenticated query context are known.

After the fork is in their past, independent spends can be included in
different parallel Kaspa DAG blocks, subject to block mass and other
inclusion rules. Two width-eight baseline spends have a combined transient
mass of 1,834,544, above the 1,000,000 limit of a single block. The harness
measures transactions locally.

The nine-lane preset verifies seven width-eight and two width-seven
batches in one query round.
[Flat fan-out measurements](#flat-fan-out-experiment)

A hypothetical one-actor-per-query layout would expose 70 independent
verification tasks. Larger forks would need to account for funding, storage,
and join mass, potentially using a join tree.

## Quick start

Use Git, Rust 1.95 or newer, and a host C compiler and linker. On Windows,
the MSVC Rust target uses Visual Studio Build Tools with C++ support. Cargo
fetches the pinned public dependencies on the first build.

```sh
git clone https://github.com/michaelsutton/kaspa-stwo-covenant-poc
cd kaspa-stwo-covenant-poc
cargo test --locked --test stwo_staged -- --nocapture
```

The test compiles the baseline and fan-out Argent contracts, loads the bundled
proof, and executes the resulting transactions in a synthetic funded ledger.
Argent lowers the actors to Silverscript, which compiles their Kaspa Script.
The compiler, Argent runtime, and harness use the same Rusty Kaspa revision.
[Baseline contract](examples/stwo_staged/verifier.ag), [fan-out contracts](examples/stwo_staged/fanout), [Cargo manifest](Cargo.toml), [Cargo.lock](Cargo.lock)

| Dependency | Revision |
| --- | --- |
| Argent | [`3b9ce310776a2da98feca41e317444cb6f1b1578`](https://github.com/michaelsutton/argent-opcodes/commit/3b9ce310776a2da98feca41e317444cb6f1b1578) |
| Silverscript | [`bea517890749974f1ec2f25acca58c83c385d721`](https://github.com/michaelsutton/silverscript/commit/bea517890749974f1ec2f25acca58c83c385d721) |
| Rusty Kaspa | [`8701782c218b1fc72a58ed6d2fdddd1aaa40b118`](https://github.com/michaelsutton/rusty-kaspa/commit/8701782c218b1fc72a58ed6d2fdddd1aaa40b118) |

### Runnable variants

| Checkout | Setup and query verification | Query transactions |
| --- | --- | ---: |
| `main` | P2SH companions with redeem-script hashes in actor state | [9–20 by preset](#flat-fan-out-experiment) |
| `batched` | P2SH companions with full script public keys in actor state, seven or eight queries per spend | 9 |
| `single-query` | Straight-line P2SH companions, one query per spend | 70 |
| `direct-argent` | Fully unrolled Argent functions in the actor input, one query per spend | 70 |

Check out any tag and rerun the same command. Every variant carries the
contracts, integration harness, fixed circuit data, and identical proof fixture.

```sh
git switch --detach single-query   # or direct-argent or batched
cargo test --locked --test stwo_staged -- --nocapture
git switch main
```

## Transaction flow

### Three-branch baseline

```mermaid
---
config:
  flowchart:
    rankSpacing: 24
    nodeSpacing: 22
    padding: 10
---
flowchart LR
    F[Fund] --> S["Setup & fork"]
    S --> L1["[0, 8)"] --> L2["[8, 16)"] --> L3["[16, 24)"] --> J[Join]
    S --> M1["[24, 32)"] --> M2["[32, 40)"] --> M3["[40, 47)"] --> J
    S --> R1["[47, 55)"] --> R2["[55, 63)"] --> R3["[63, 70)"] --> J
    S -->|Coordinator UTXO| J
    J --> A[Receipt UTXO]
    classDef lane1 fill:#dcfce7,color:#17332a,stroke:#15803d
    classDef lane2 fill:#dbeafe,color:#1e3a5f,stroke:#1d4ed8
    classDef lane3 fill:#fae8ff,color:#452653,stroke:#a21caf
    class L1,L2,L3 lane1
    class M1,M2,M3 lane2
    class R1,R2,R3 lane3
```

The baseline verifies nine batches in three query rounds. The full run has
12 transactions, with six on its longest dependency path.

Setup binds the preprocessed root and public output digest, checks
Fiat–Shamir, proof of work, LogUp, and composition, then derives and
authenticates the 2,240-byte query context. `Setup.fork` gives each query
branch a distinct covenant ID and commits the context digest and the query
verifier redeem-script hashes.

Each query batch authenticates consecutive records against the context,
including trace openings, the DEEP quotient, and FRI folding. The exact
next slot and branch end are checked by the actor. The 23-slot branches
finish with a width-seven spend. The 24-slot branch advances in three
width-eight spends. `Join.accept` verifies that the three original forked
covenants reach their assigned ends, share the coordinator and context, and
publish the accepted statement on the original session covenant ID. A receipt
consumer authenticates that ID from the funding transaction.

### The temporary second script

These two inputs spend separate UTXOs in one transaction.

```mermaid
---
config:
  flowchart:
    rankSpacing: 24
    nodeSpacing: 22
    padding: 10
---
flowchart LR
    K[Verifier hash] -->|P2SH key| A[Argent actor]
    P[Shared payload] --> A
    P --> V[P2SH verifier]
    A --> B[Both valid]
    V --> B
    B --> N[Next output]
```

The second input reveals a straight-line verifier redeem script. Setup pins
its 32-byte BLAKE2b-256 hash in actor state and checks the public statement.
Each Query actor selects the pinned hash for its batch width and checks the
context, cursor, and successor state. Argent's `ScriptPubKeyP2SH` constructor
rebuilds the canonical 37-byte versioned key from the selected hash. Each actor
compares the complete key with `tx.inputs[1].scriptPubKey`.
The actor and companion read the same transaction payload and both must
succeed. Each branch spends its own companions.

The draft consensus extension supplies BLAKE2s and QM31 primitives. The
proof verifier itself runs at the covenant-script layer. The second input
is a temporary way to use a compact instruction schedule with regular
Argent actors. Compiler-checked inline assembly could move that schedule
into the actor input. A small `Done` actor can then reduce the size of the
join witnesses.

## Proof profile

The bundled fixture is Alex's Cairo recursion proof from Rusty Kaspa PR
#1195. It has 70 queries, log blowup 1, FRI fold step 1, 26 bits of FRI
grinding, and a trace size of 2^21. The encoded setup prefix is 6,808
bytes and the 70 query records are 12,156 bytes each, totaling 857,728
bytes before context, script, or transaction overhead. The upstream
JSON export is 2,518,190 bytes. [Rusty Kaspa PR #1195](https://github.com/kaspanet/rusty-kaspa/pull/1195)

StarkWare's separate Starknet L1 authorization-proof benchmark reports
1,185,676 bytes, 153 queries, log blowup 1, FRI fold step 4, and 27 bits of
FRI grinding. That benchmark uses different circuit keys and proof encoding.
The Kaspa results below are for the bundled 70-query fixture.
[Benchmark revision](https://github.com/starkware-libs/starknet-l1/commit/3de81e730c7a78e5ec18a605cc8b45ff1ed952b2)

## Measurements

The ledger follows outpoints from one synthetic funding UTXO. It checks
value conservation, covenant bindings, VM execution with committed compute
budgets, script limits, P2SH signature-op policy, and the default relay fee
floor. Compute and storage mass are capped at 500,000 each. Transient mass
is capped at 1,000,000, or 250,000 estimated serialized bytes. The test
pays a fixed 0.5 KAS fee per successful transaction. Results are local
measurements with the pinned VM and its mainnet parameter set.

The integration tests cover modified proof openings and contexts, missed and
replayed slots, incomplete branches, substituted verifier scripts for standard
and alternate batch widths, and forged lineage or receipts.

| Proof run | Transactions | Estimated bytes | Compute mass | Transient mass | Fixed test fees |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single-query companions (`single-query` tag) | 73 | 2,162,743 | 2,327,913 | 8,650,972 | 36.5 KAS |
| Direct Argent (`direct-argent` tag) | 73 | 3,160,525 | 3,474,115 | 12,642,100 | 36.5 KAS |
| Batched companions (`batched` tag) | 12 | 2,058,919 | 2,188,059 | 8,235,676 | 6 KAS |
| Three-branch batched baseline (`main`) | 12 | 2,058,789 | 2,187,929 | 8,235,156 | 6 KAS |

For the direct comparison, the single-query and direct Setup redeem scripts
are 1,091 and 53,448 bytes. The Query redeem scripts are 330 and 27,958 bytes.
The companion approach also puts 34,099 bytes of setup verifier or 15,096
bytes of query verifier in the second input. The direct Join reaches 85,930
estimated bytes because it spends three completed Query actors whose
signature scripts carry the verifier again. The equivalent companion Join
is 3,195 bytes.

A batched query payload carries the first slot, shared context, and its
records. Every additional record avoids repeating 2,244 bytes of slot and
context data. Across nine batches this saves 136,884 payload bytes. Wider
serialized offsets in the unrolled verifier add 69,961 companion signature
script bytes versus the 70 single-query transactions.

| Queries per batch | Payload bytes | Verifier redeem bytes | Full transaction bytes | Full transient mass | Result |
| ---: | ---: | ---: | ---: | ---: | --- |
| 7 | 87,336 | 112,259 | 200,517 | 802,068 | Accepted |
| 8 | 99,492 | 128,904 | 229,318 | 917,272 | Accepted |
| 9 | 111,648 | 145,549 | 258,119 | 1,032,476 | Exceeds transient mass |
| 10 | 123,804 | 162,194 | 286,920 | 1,147,680 | Exceeds transient mass |

Both inputs execute successfully before the funded width-nine and
width-ten candidates hit the transaction mass check. Width eight has
20,682 estimated bytes of headroom. The standalone sweeps also fail the
transient check at widths nine and ten.

## Proposed single-input optimization

The direct Argent tag demonstrates single-input verification. Its compiler
output is the measured direct baseline above. A follow-on can retain the
compact instruction schedule of the companions inside compiler-checked
assembly bodies:

1. Add assembly-bodied helpers in SilverScript and expose them to Argent.
   Pin each helper's parameter and result types, script-number and sign
   conventions, field widths, and permitted opcodes to the same VM revision.
   Keep the setup and query schedules fully unrolled.
2. Give each helper its own checked operand frame. Validate data-stack and
   altstack effects, type and depth at every branch merge, initialization,
   and a balanced return with declared results. Compile those helpers into
   the same actor input while leaving payload, state, transition, and lineage
   checks in Argent.
3. On the last validated batch, transition the branch to a small `Done`
   actor on the same covenant ID. Keep the coordinator, branch range, and
   context in that state. Join authenticates the three `Done` inputs so their
   signature scripts carry only the completion checks.
4. Run the same valid and tampered proof cases against the single-query,
   batched-companion, direct Argent, and assembly-bodied paths. Measure the
   full Setup, Query, and Join transactions with committed budgets. A/B
   acceptance requires the same accepted statement and branch semantics,
   rejection of the same malformed inputs, and the intended size/VM-unit
   gains within the configured limits.

## Provenance and license

Alex (GitHub `@saefstroem`) contributed the upstream proof fixture, circuit
export, script verifier, and draft opcode implementation in Rusty Kaspa PR
#1195. The [fixture provenance](tests/stwo_staged/data/README.md) records the
exact source revision and blob identity. The staged covenant contracts and
external harness were adapted from the Argent experiment. See
[LICENSE](LICENSE) and [the Kaspa license notice](licenses/rusty-kaspa-ISC.txt).

## Flat fan-out experiment

At nine or more lanes, every measured layout uses one setup fork, one query
transaction per lane, and one join. Each sibling spend has its own actor and
companion UTXOs. Once the fork and query context are known, the sibling
transactions can be constructed and submitted independently. The join spends
the coordinator and all completed query outputs to produce the accepted receipt.

The table counts funding, fork, query spends, and join. Byte counts are
consensus estimates of full transactions, including scripts. The harness
executes the covenants and checks the accepted receipt in a synthetic ledger.
Live-node acceptance, mempool behavior, throughput, and latency remain
unmeasured.

| Lanes | Batches (count × queries) | Query rounds | Transactions | Fork bytes | Join bytes | Peak query bytes / transient mass | Run bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [3](examples/stwo_staged/verifier.ag) | 7 × 8 + 2 × 7 | 3 | 12 | 47,422 | 4,446 | 229,318 / 917,272 | 2,058,683 |
| [6](examples/stwo_staged/fanout/verifier-6.ag) | 7 × 8 + 2 × 7 | 2 | 12 | 50,315 | 8,318 | 229,318 / 917,272 | 2,065,501 |
| [9](examples/stwo_staged/fanout/verifier-9.ag) | 7 × 8 + 2 × 7 | 1 | 12 | 53,196 | 12,179 | 229,318 / 917,272 | 2,072,402 |
| [12](examples/stwo_staged/fanout/verifier-12.ag) | 10 × 6 + 2 × 5 | 1 | 15 | 56,233 | 16,162 | 171,716 / 686,864 | 2,076,311 |
| [14](examples/stwo_staged/fanout/verifier-14.ag) | 14 × 5 | 1 | 17 | 58,386 | 18,909 | 142,915 / 571,660 | 2,079,137 |
| [15](examples/stwo_staged/fanout/verifier-15.ag) | 10 × 5 + 5 × 4 | 1 | 18 | 59,443 | 20,279 | 142,915 / 571,660 | 2,080,517 |
| [18](examples/stwo_staged/fanout/verifier-18.ag) | 16 × 4 + 2 × 3 | 1 | 21 | 59,885 | 20,040 | 113,990 / 455,960 | 2,075,387 |
| [20](examples/stwo_staged/fanout/verifier-20.ag) | 10 × 4 + 10 × 3 | 1 | 23 | 58,846 | 18,158 | 113,895 / 455,580 | 2,068,244 |

At 18 lanes, two of the largest query spends use 911,920 of the 1,000,000
transient mass allowed per block. That cap has room for one width-eight spend
from the baseline at 917,272. The three-lane funding transaction here is 106
bytes smaller than in [Measurements](#measurements) because the experiment
funds only the companions it needs and omits the output used by a negative test.

At 18 lanes, the generated contract removes the unused alternate-verifier
fields and retains both batch verifier hashes in each query output. At 20
lanes, each query output stores just the hash for its assigned batch. Each
actor derives the canonical P2SH key from the selected hash and compares
the full key with `tx.inputs[1].scriptPubKey`.

Ten genesis covenant IDs each identify a pair of distinct query UTXOs that
pin the same verifier hash. Each query spend checks its starting slot.
The join authenticates each completed input by its expected endpoint,
coordinator ID, and transcript. The harness rejects a premature join and a
join that swaps the two inputs under one ID. The paired layout reduces the
fork and join sizes compared with the 18-lane layout.

### Reproduce the measurements

Use the toolchain in [Quick start](#quick-start) and run from the repository
root after cloning. Set `STWO_FANOUT_WIDTHS` to `3,6,9,12,14,15,18,20` to run
every preset or pick a subset as shown below. The default is `3,9,14,18,20`.
The harness compiles the checked-in Argent contract for each preset. For wider
layouts, it also checks that the file matches the generator's output.
[Baseline contract](examples/stwo_staged/verifier.ag), [experiment harness](tests/stwo_staged/fanout.rs)

```sh
STWO_FANOUT_WIDTHS=9,18,20 cargo test --locked --test stwo_staged measure_real_fork_join -- --nocapture
```

In PowerShell, set the variable before invoking Cargo.

```powershell
$env:STWO_FANOUT_WIDTHS = '9,18,20'
cargo test --locked --test stwo_staged measure_real_fork_join -- --nocapture
```
