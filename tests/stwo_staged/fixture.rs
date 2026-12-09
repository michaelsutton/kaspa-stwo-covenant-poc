use blake2::{Blake2s256, Digest};
use serde::Deserialize;

use super::emitter::{ONE, P, Pt, Q, ZERO, e4, eq_};
use super::query::{
    COLUMN_COUNTS, COMPONENT_LOG_SIZES, GROUP_COUNT, INTERACTION_COLUMNS, LOG_TRACE_SIZE, gen_pt, leaf_order, responses,
};
pub(super) use super::query::{CONTEXT_LEN, LAYER_COUNT as FRI_LAYERS, QUERY_COUNT as N_QUERIES, RECORD_LEN as QUERY_LEN};

pub(super) const LOG_BLOWUP: u32 = 1;
pub(super) const FRI_POW_BITS: u32 = 26;
pub(super) const INTERACTION_POW_BITS: u32 = 20;
pub(super) const OODS_POW_BITS: u32 = 16;
pub(super) const POW_PREFIX: u32 = 0x12345678;

pub(super) const TRACE_ROOT: usize = 16;
pub(super) const INTERACTION_ROOT: usize = 48;
pub(super) const COMPOSITION_ROOT: usize = 80;
pub(super) const INTERACTION_NONCE: usize = 112;
pub(super) const OODS_NONCE: usize = 120;
pub(super) const CLAIMED_SUMS: usize = 128;
pub(super) const OODS_START: usize = CLAIMED_SUMS + 16 * COMPONENT_LOG_SIZES.len();
pub(super) const OODS_LEN: usize =
    16 * (COLUMN_COUNTS[0] + COLUMN_COUNTS[1] + COLUMN_COUNTS[2] + COLUMN_COUNTS[3] + 4 * COMPONENT_LOG_SIZES.len());
pub(super) const FRI_ROOTS: usize = OODS_START + OODS_LEN;
pub(super) const LAST_LAYER: usize = FRI_ROOTS + 32 * FRI_LAYERS;
pub(super) const FRI_NONCE: usize = LAST_LAYER + 16;
pub(super) const PREFIX_LEN: usize = FRI_NONCE + 8;

pub(super) struct Fixture {
    pub root: [u8; 32],
    pub digest: [u8; 32],
    pub prefix: Vec<u8>,
    pub context: Vec<u8>,
    pub queries: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
struct ProofFixture {
    statement: Statement,
    proof: Proof,
}

#[derive(Deserialize)]
struct Statement {
    preprocessed_root: [u32; 8],
    output_digest: [u32; 8],
}

#[derive(Deserialize)]
struct Proof {
    channel_salt: Q,
    trace_root: [u32; 8],
    interaction_root: [u32; 8],
    composition_root: [u32; 8],
    interaction_pow_nonce: [u32; 2],
    oods_pow_nonce: [u32; 2],
    claimed_sums: Vec<Q>,
    pre_at_oods: Vec<Q>,
    trace_at_oods: Vec<Q>,
    int_at_prev: Vec<Option<Q>>,
    int_at_oods: Vec<Q>,
    comp_at_oods: Vec<Q>,
    fri_roots: Vec<[u32; 8]>,
    fri_last_layer: [Q; 1],
    fri_pow_nonce: [u32; 2],
    samples: [Vec<Vec<u32>>; 4],
    auth_paths: [Vec<Vec<[u32; 8]>>; 4],
    fri_witness: Vec<Vec<[Q; 2]>>,
    fri_auth_paths: Vec<Vec<Vec<[u32; 8]>>>,
}

pub(super) struct OodsLayout {
    pub pre: Vec<usize>,
    pub trace: Vec<usize>,
    pub interaction: Vec<usize>,
    pub previous: Vec<Option<usize>>,
    pub composition: Vec<usize>,
    pub responses: Vec<(usize, usize)>,
}

impl OodsLayout {
    pub(super) fn for_circuit() -> Self {
        let mut cursor = OODS_START;
        let mut next = || {
            let offset = cursor;
            cursor += 16;
            offset
        };
        let pre: Vec<_> = (0..COLUMN_COUNTS[0]).map(|_| next()).collect();
        let trace: Vec<_> = (0..COLUMN_COUNTS[1]).map(|_| next()).collect();
        let mut interaction = Vec::with_capacity(COLUMN_COUNTS[2]);
        let mut previous = Vec::with_capacity(COLUMN_COUNTS[2]);
        for count in INTERACTION_COLUMNS {
            for column in 0..count {
                let prev_offset = (column >= count - 4).then(&mut next);
                let current_offset = next();
                interaction.push(current_offset);
                previous.push(prev_offset);
            }
        }
        let composition: Vec<_> = (0..COLUMN_COUNTS[3]).map(|_| next()).collect();
        assert_eq!(cursor, FRI_ROOTS);
        let responses = responses()
            .into_iter()
            .map(|(tree, column, group)| {
                let offset = match (tree, group) {
                    (0, _) => pre[column],
                    (1, _) => trace[column],
                    (2, 2) => previous[column].expect("previous interaction offset"),
                    (2, _) => interaction[column],
                    (3, _) => composition[column],
                    _ => unreachable!(),
                };
                (group, offset)
            })
            .collect();
        Self { pre, trace, interaction, previous, composition, responses }
    }
}

pub(super) fn fri_config() -> Vec<u8> {
    words(&[FRI_POW_BITS, LOG_BLOWUP, N_QUERIES as u32, 0, 1])
}

pub(super) fn circuit_config() -> Vec<u8> {
    std::iter::once(LOG_BLOWUP as u8).chain(COMPONENT_LOG_SIZES.map(|log| log as u8)).collect()
}

pub(super) fn group_offsets() -> [Pt; GROUP_COUNT] {
    let mut offsets = [[1, 0]; GROUP_COUNT];
    for (component, size) in COMPONENT_LOG_SIZES.into_iter().enumerate() {
        let group = if component == 0 { 1 } else { component + 2 };
        offsets[group] = gen_pt(LOG_TRACE_SIZE - size);
    }
    let [x, y] = gen_pt(LOG_TRACE_SIZE);
    offsets[2] = [x, sub(0, y)];
    offsets
}

pub(super) fn load_fixture() -> Fixture {
    let fixture: ProofFixture = serde_json::from_str(include_str!("data/recursion_proof_b1_q70.json")).expect("Alex's b1 q70 proof");
    let ProofFixture { statement, proof } = fixture;
    let root = words(&statement.preprocessed_root).try_into().unwrap();
    let digest = words(&statement.output_digest).try_into().unwrap();
    let prefix = encode_prefix(&proof);
    let context = derive_context(&prefix, root, digest);
    let queries = encode_queries(&proof);
    Fixture { root, digest, prefix, context, queries }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn encode_prefix(proof: &Proof) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(PREFIX_LEN);
    prefix.extend(eq_(proof.channel_salt));
    prefix.extend(words(&proof.trace_root));
    prefix.extend(words(&proof.interaction_root));
    prefix.extend(words(&proof.composition_root));
    prefix.extend(words(&proof.interaction_pow_nonce));
    prefix.extend(words(&proof.oods_pow_nonce));
    prefix.extend(proof.claimed_sums.iter().copied().flat_map(eq_));
    prefix.extend(proof.pre_at_oods.iter().copied().flat_map(eq_));
    prefix.extend(proof.trace_at_oods.iter().copied().flat_map(eq_));
    for (previous, current) in proof.int_at_prev.iter().zip(&proof.int_at_oods) {
        prefix.extend(previous.iter().copied().flat_map(eq_));
        prefix.extend(eq_(*current));
    }
    prefix.extend(proof.comp_at_oods.iter().copied().flat_map(eq_));
    assert_eq!(prefix.len(), FRI_ROOTS);
    prefix.extend(proof.fri_roots.iter().flat_map(|root| words(root)));
    prefix.extend(eq_(proof.fri_last_layer[0]));
    prefix.extend(words(&proof.fri_pow_nonce));
    assert_eq!(prefix.len(), PREFIX_LEN);
    prefix
}

fn encode_queries(proof: &Proof) -> Vec<Vec<u8>> {
    let order = std::array::from_fn::<_, 4, _>(leaf_order);
    (0..N_QUERIES)
        .map(|slot| {
            let mut record = Vec::with_capacity(QUERY_LEN);
            for (tree, columns) in order.iter().enumerate() {
                record.extend(columns.iter().flat_map(|&column| e4(proof.samples[tree][column][slot])));
                record.extend(proof.auth_paths[tree][slot].iter().flat_map(|node| words(node)));
            }
            for layer in 0..FRI_LAYERS {
                record.extend(proof.fri_witness[layer][slot].iter().copied().flat_map(eq_));
                record.extend(proof.fri_auth_paths[layer][slot].iter().flat_map(|node| words(node)));
            }
            assert_eq!(record.len(), QUERY_LEN);
            record
        })
        .collect()
}

#[derive(Default)]
struct Channel {
    digest: [u8; 32],
    draws: u32,
}

fn blake2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

impl Channel {
    fn mix(&mut self, bytes: &[u8]) {
        self.digest = blake2s(&[&self.digest, bytes]);
        self.draws = 0;
    }

    fn draw(&mut self) -> Q {
        let digest = blake2s(&[&self.digest, &self.draws.to_le_bytes(), &[0]]);
        self.draws += 1;
        std::array::from_fn(|i| {
            let limbs = &digest[8 * i..8 * i + 8];
            (u64::from_le_bytes(limbs.try_into().unwrap()) % u64::from(P)) as u32
        })
    }

    fn pow(&mut self, bits: u32, nonce: &[u8]) {
        let commitment = blake2s(&[&POW_PREFIX.to_le_bytes(), &self.digest, &bits.to_le_bytes()]);
        let result = blake2s(&[&commitment, nonce]);
        let low_word = u32::from_le_bytes(result[..4].try_into().unwrap());
        assert_eq!(low_word % (1 << bits), 0, "fixture proof of work");
        self.mix(nonce);
    }
}

fn derive_context(prefix: &[u8], root: [u8; 32], output: [u8; 32]) -> Vec<u8> {
    let mut channel = Channel::default();
    channel.mix(&prefix[..16]);
    channel.mix(&fri_config());
    channel.mix(&root);
    channel.mix(&blake2s(&[&circuit_config(), &root]));
    channel.mix(&output);
    channel.mix(&prefix[TRACE_ROOT..TRACE_ROOT + 32]);
    channel.pow(INTERACTION_POW_BITS, &prefix[INTERACTION_NONCE..INTERACTION_NONCE + 8]);
    channel.draw(); // Interaction element z
    channel.draw(); // Interaction element alpha
    channel.mix(&prefix[CLAIMED_SUMS..OODS_START]);
    channel.mix(&prefix[INTERACTION_ROOT..INTERACTION_ROOT + 32]);
    channel.draw(); // Composition coefficient
    channel.mix(&prefix[COMPOSITION_ROOT..COMPOSITION_ROOT + 32]);
    channel.pow(OODS_POW_BITS, &prefix[OODS_NONCE..OODS_NONCE + 8]);
    let t = channel.draw();
    let t2 = qmul(t, t);
    let den_inv = qinv(qadd(ONE, t2));
    let x = qmul(qsub(ONE, t2), den_inv);
    let y = qmul(qadd(t, t), den_inv);
    channel.mix(&prefix[OODS_START..FRI_ROOTS]);
    let quotient_coefficient = channel.draw();
    let mut fold_challenges = Vec::with_capacity(FRI_LAYERS);
    for fri_root in prefix[FRI_ROOTS..LAST_LAYER].chunks_exact(32) {
        channel.mix(fri_root);
        fold_challenges.push(channel.draw());
    }
    channel.mix(&prefix[LAST_LAYER..LAST_LAYER + 16]);
    channel.pow(FRI_POW_BITS, &prefix[FRI_NONCE..FRI_NONCE + 8]);

    let rotations = group_offsets();
    let group_points = rotations.map(|[cx, cy]| (qsub(qmul(x, m(cx)), qmul(y, m(cy))), qadd(qmul(x, m(cy)), qmul(y, m(cx)))));
    let mut a = [ZERO; GROUP_COUNT];
    let mut weighted_sum = [ZERO; GROUP_COUNT];
    let mut power = [0, 0, P - 2, 0];
    for (group, offset) in OodsLayout::for_circuit().responses {
        let value = std::array::from_fn(|i| u32::from_le_bytes(prefix[offset + 4 * i..offset + 4 * i + 4].try_into().unwrap()));
        a[group] = qadd(a[group], qmul(power, imaginary(value)));
        weighted_sum[group] = qadd(weighted_sum[group], qmul(power, value));
        power = qmul(power, quotient_coefficient);
    }

    let mut context = Vec::with_capacity(CONTEXT_LEN);
    context.extend(root);
    context.extend(&prefix[TRACE_ROOT..COMPOSITION_ROOT + 32]);
    context.extend(&prefix[FRI_ROOTS..LAST_LAYER]);
    context.extend(fold_challenges.into_iter().flat_map(eq_));
    context.extend(&prefix[LAST_LAYER..LAST_LAYER + 16]);
    context.extend(eq_(quotient_coefficient));
    for (group, (gx, gy)) in group_points.into_iter().enumerate() {
        let d = imaginary(gy);
        let e = imaginary(gx);
        let f = qsub(qmul(d, gx), qmul(e, gy));
        let b = qsub(qmul(d, weighted_sum[group]), qmul(a[group], gy));
        context.extend([a[group], b, d, e, f].into_iter().flat_map(eq_));
    }
    context.extend(channel.digest);
    assert_eq!(context.len(), CONTEXT_LEN);
    context
}

fn add(a: u32, b: u32) -> u32 {
    (a + b) % P
}

fn sub(a: u32, b: u32) -> u32 {
    (a + P - b) % P
}

fn mul(a: u32, b: u32) -> u32 {
    (u64::from(a) * u64::from(b) % u64::from(P)) as u32
}

fn cmul([a, b]: Pt, [c, d]: Pt) -> Pt {
    [sub(mul(a, c), mul(b, d)), add(mul(a, d), mul(b, c))]
}

fn qadd(a: Q, b: Q) -> Q {
    std::array::from_fn(|i| add(a[i], b[i]))
}

fn qsub(a: Q, b: Q) -> Q {
    std::array::from_fn(|i| sub(a[i], b[i]))
}

fn qmul([a0, a1, a2, a3]: Q, [b0, b1, b2, b3]: Q) -> Q {
    let ac = cmul([a0, a1], [b0, b1]);
    let [e, f] = cmul([a2, a3], [b2, b3]);
    let ad = cmul([a0, a1], [b2, b3]);
    let bc = cmul([a2, a3], [b0, b1]);
    [add(ac[0], sub(add(e, e), f)), add(ac[1], add(add(f, f), e)), add(ad[0], bc[0]), add(ad[1], bc[1])]
}

fn qinv(mut base: Q) -> Q {
    assert_ne!(base, ZERO);
    let mut result = ONE;
    let mut power = u128::from(P).pow(4) - 2;
    while power > 0 {
        if power & 1 == 1 {
            result = qmul(result, base);
        }
        base = qmul(base, base);
        power >>= 1;
    }
    result
}

fn m(value: u32) -> Q {
    [value, 0, 0, 0]
}

fn imaginary(value: Q) -> Q {
    [0, 0, value[2], value[3]]
}
