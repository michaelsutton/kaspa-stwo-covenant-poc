use std::collections::{BTreeMap, HashMap, HashSet};

use argent::builder::{TxContext, covenant_engine_flags};
use kaspa_consensus_core::{
    Hash,
    config::params::MAINNET_PARAMS,
    constants::{MAX_SOMPI, SOMPI_PER_KASPA, TX_VERSION_TOCCATA},
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::{MassCalculator, transaction_estimated_serialized_size},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{PopulatedTransaction, ScriptPublicKey, Transaction, TransactionOutpoint, UtxoEntry, VerifiableTransaction},
};
use kaspa_txscript::{
    EngineCtx, TxScriptEngine, caches::Cache, covenants::CovenantsContext, p2sh_sig_scanner, pay_to_script_hash_script,
    pay_to_script_hash_signature_script, script_class::ScriptClass,
};

pub(super) const TRANSACTION_FEE: u64 = SOMPI_PER_KASPA / 2;
pub(super) const BRANCH_VALUE: u64 = 20 * SOMPI_PER_KASPA;
pub(super) const COMPANION_VALUE: u64 = SOMPI_PER_KASPA;
pub(super) const JOIN_VALUE: u64 = 2 * SOMPI_PER_KASPA;

pub(super) struct Companion {
    pub spk: ScriptPublicKey,
    redeem_script_hash: [u8; 32],
    signature_script: Vec<u8>,
}

impl Companion {
    pub fn new(redeem_script: Vec<u8>) -> Self {
        let spk = pay_to_script_hash_script(&redeem_script);
        // Kaspa P2SH uses unkeyed BLAKE2b with a 32-byte output.
        let digest = blake2b_simd::Params::new().hash_length(32).hash(&redeem_script);
        let redeem_script_hash = digest.as_bytes().try_into().expect("BLAKE2b-256 digest fits");
        let signature_script = pay_to_script_hash_signature_script(redeem_script, Vec::new()).expect("companion redeem script fits");
        Self { spk, redeem_script_hash, signature_script }
    }

    pub fn redeem_script_hash(&self) -> [u8; 32] {
        self.redeem_script_hash
    }

    pub fn spend<'a>(&self, context: TxContext<'a>, output: &Coin) -> TxContext<'a> {
        context.input(output.outpoint, output.entry.clone(), self.signature_script.clone(), 0)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Coin {
    pub outpoint: TransactionOutpoint,
    pub entry: UtxoEntry,
}

impl Coin {
    pub fn covenant(&self) -> Hash {
        self.entry.covenant_id.expect("actor coin has covenant ID")
    }
}

#[derive(Debug)]
pub(super) struct TxMeasurement {
    pub payload_bytes: usize,
    pub estimated_bytes: u64,
    pub sigscript_bytes: Vec<usize>,
    pub compute_mass: u64,
    pub transient_mass: u64,
    pub storage_mass: u64,
    pub input_units: Vec<u64>,
}

#[derive(Default)]
struct StageMetrics {
    transactions: usize,
    bytes: u64,
    total_bytes: u64,
    compute: u64,
    total_compute: u64,
    transient: u64,
    total_transient: u64,
    storage: u64,
    script_units: u64,
    total_script_units: u64,
    fees: u64,
}

#[derive(Default)]
pub(super) struct Ledger {
    unspent: HashMap<TransactionOutpoint, UtxoEntry>,
    stages: BTreeMap<&'static str, StageMetrics>,
}

impl Ledger {
    pub fn fund(&mut self, spk: ScriptPublicKey, value: u64) -> Coin {
        assert!(self.unspent.is_empty());
        let outpoint = TransactionOutpoint::new(Hash::from_u64_word(1), 0);
        let entry = UtxoEntry::new(value, spk, 1, false, None);
        self.unspent.insert(outpoint, entry.clone());
        Coin { outpoint, entry }
    }

    pub fn accept(&mut self, stage: &'static str, transaction: Transaction) -> Vec<Coin> {
        self.accept_measured(stage, transaction).0
    }

    pub fn accept_measured(&mut self, stage: &'static str, mut transaction: Transaction) -> (Vec<Coin>, TxMeasurement) {
        let params = &MAINNET_PARAMS;
        assert_eq!(transaction.version, TX_VERSION_TOCCATA);
        assert_eq!(transaction.subnetwork_id, SUBNETWORK_ID_NATIVE);
        assert_eq!(transaction.gas, 0);
        assert_eq!(transaction.lock_time, 0);
        assert!(!transaction.inputs.is_empty() && transaction.inputs.len() <= params.max_tx_inputs);
        assert!(!transaction.outputs.is_empty() && transaction.outputs.len() <= params.max_tx_outputs);

        let mut spent = HashSet::new();
        let entries = transaction
            .inputs
            .iter()
            .map(|input| {
                assert!(spent.insert(input.previous_outpoint), "duplicate input in {stage}");
                assert!(input.signature_script.len() <= params.max_signature_script_len, "signature script size in {stage}");
                let entry = self.unspent.get(&input.previous_outpoint).expect("input spends a ledger UTXO");
                assert_eq!(ScriptClass::from_script(&entry.script_public_key), ScriptClass::ScriptHash);
                assert!(p2sh_sig_scanner(&input.signature_script, &entry.script_public_key) <= 15);
                entry.clone()
            })
            .collect::<Vec<_>>();
        assert!(transaction.outputs.iter().all(|output| {
            (SOMPI_PER_KASPA..=MAX_SOMPI).contains(&output.value)
                && output.script_public_key.version() == ScriptClass::ScriptHash.version()
                && output.script_public_key.script().len() <= params.max_script_public_key_len
                && ScriptClass::from_script(&output.script_public_key) == ScriptClass::ScriptHash
        }));
        let input_value: u64 = entries.iter().map(|entry| entry.amount).sum();
        let output_value: u64 = transaction.outputs.iter().map(|output| output.value).sum();
        assert!(input_value <= MAX_SOMPI && output_value <= MAX_SOMPI);
        let fee = input_value.checked_sub(output_value).expect("transaction conserves value");
        assert_eq!(fee, TRANSACTION_FEE);

        let calculator = MassCalculator::new_with_consensus_params(params);
        let non_contextual = calculator.calc_non_contextual_masses(&transaction);
        let populated = PopulatedTransaction::new(&transaction, entries);
        let storage = calculator.calc_contextual_masses(&populated).expect("storage mass computes").storage_mass;
        let limits = params.block_mass_limits;
        assert!(non_contextual.compute_mass <= limits.compute, "compute mass in {stage}: {non_contextual:?}");
        assert!(non_contextual.transient_mass <= limits.transient, "transient mass in {stage}: {non_contextual:?}");
        assert!(storage <= limits.storage, "storage mass in {stage}: {storage}");

        let fee_mass = non_contextual.compute_mass.max(non_contextual.normalized_transient(&limits.cofactors()));
        let relay_rate = 100_000;
        let fee_floor = fee_mass * relay_rate / 1000;
        assert!(fee >= if fee_floor == 0 { relay_rate } else { fee_floor });

        // Use actual ledger UTXOs and each transaction's committed script-unit limit.
        let sig_cache = Cache::new(100);
        let sighashes = SigHashReusedValuesUnsync::new();
        let covenants = CovenantsContext::from_tx(&populated).expect("covenant bindings validate");
        let mut input_units = Vec::with_capacity(transaction.inputs.len());
        for (index, (input, entry)) in populated.populated_inputs().enumerate() {
            assert!(input.compute_commit.compute_budget().is_some());
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &populated,
                input,
                index,
                entry,
                EngineCtx::new(&sig_cache).with_reused(&sighashes).with_covenants_ctx(&covenants),
                covenant_engine_flags(),
                input.compute_commit.allowed_script_units(),
            );
            vm.execute().unwrap_or_else(|err| panic!("ledger rejected {stage} input {index}: {err}"));
            input_units.push(vm.used_script_units().0);
        }
        transaction.set_storage_mass(storage);
        transaction.finalize();

        let metrics = self.stages.entry(stage).or_default();
        metrics.transactions += 1;
        let bytes = transaction_estimated_serialized_size(&transaction);
        metrics.bytes = metrics.bytes.max(bytes);
        metrics.total_bytes += bytes;
        metrics.compute = metrics.compute.max(non_contextual.compute_mass);
        metrics.total_compute += non_contextual.compute_mass;
        metrics.transient = metrics.transient.max(non_contextual.transient_mass);
        metrics.total_transient += non_contextual.transient_mass;
        metrics.storage = metrics.storage.max(storage);
        let script_units = input_units.iter().sum();
        metrics.script_units = metrics.script_units.max(script_units);
        metrics.total_script_units += script_units;
        metrics.fees += fee;

        let measurement = TxMeasurement {
            payload_bytes: transaction.payload.len(),
            estimated_bytes: bytes,
            sigscript_bytes: transaction.inputs.iter().map(|input| input.signature_script.len()).collect(),
            compute_mass: non_contextual.compute_mass,
            transient_mass: non_contextual.transient_mass,
            storage_mass: storage,
            input_units,
        };

        for outpoint in spent {
            self.unspent.remove(&outpoint);
        }
        let coins = transaction
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| {
                let outpoint = TransactionOutpoint::new(transaction.id(), index.try_into().expect("output index fits u32"));
                let entry = UtxoEntry::new(
                    output.value,
                    output.script_public_key.clone(),
                    2,
                    false,
                    output.covenant.map(|binding| binding.covenant_id),
                );
                assert!(self.unspent.insert(outpoint, entry.clone()).is_none());
                Coin { outpoint, entry }
            })
            .collect();
        (coins, measurement)
    }

    pub fn report(&self) {
        println!("stage           count  max bytes  max compute  max transient  max storage  max transaction units  total sompi fees");
        for (stage, metrics) in &self.stages {
            println!(
                "{stage:15} {:>5} {:>10} {:>12} {:>14} {:>12} {:>20} {:>17}",
                metrics.transactions,
                metrics.bytes,
                metrics.compute,
                metrics.transient,
                metrics.storage,
                metrics.script_units,
                metrics.fees
            );
        }
        let honest = self.stages.iter().filter(|&(stage, _)| *stage != "test forgery").map(|(_, metrics)| metrics);
        let (count, bytes, compute, transient, units, fees) =
            honest.fold((0, 0, 0, 0, 0, 0), |(count, bytes, compute, transient, units, fees), stage| {
                (
                    count + stage.transactions,
                    bytes + stage.total_bytes,
                    compute + stage.total_compute,
                    transient + stage.total_transient,
                    units + stage.total_script_units,
                    fees + stage.fees,
                )
            });
        println!(
            "honest totals: {count} transactions, {bytes} estimated serialized bytes, {compute} compute mass, {transient} transient mass, {units} script units, {fees} sompi fees"
        );
    }
}
