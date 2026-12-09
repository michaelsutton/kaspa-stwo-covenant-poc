use std::collections::{BTreeMap, HashMap, HashSet};

use argent::builder::{TxContext, covenant_engine_flags};
use kaspa_consensus_core::{
    Hash,
    config::params::MAINNET_PARAMS,
    constants::{MAX_SCRIPT_PUBLIC_KEY_VERSION, MAX_SOMPI, SOMPI_PER_KASPA, TX_VERSION_TOCCATA},
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::{MassCalculator, transaction_estimated_serialized_size},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{PopulatedTransaction, ScriptPublicKey, Transaction, TransactionOutpoint, UtxoEntry, VerifiableTransaction},
};
use kaspa_txscript::{
    EngineCtx, TxScriptEngine, caches::Cache, covenants::CovenantsContext, opcodes::codes::OpTrue, p2sh_sig_scanner,
    pay_to_script_hash_script, pay_to_script_hash_signature_script, script_class::ScriptClass,
};

pub(super) const TRANSACTION_FEE: u64 = SOMPI_PER_KASPA / 2;
pub(super) const BRANCH_VALUE: u64 = 20 * SOMPI_PER_KASPA;
pub(super) const TEST_FUNDING_VALUE: u64 = 2 * SOMPI_PER_KASPA;
pub(super) const JOIN_VALUE: u64 = 2 * SOMPI_PER_KASPA;

pub(super) struct FundingScript {
    pub spk: ScriptPublicKey,
    signature_script: Vec<u8>,
}

impl FundingScript {
    pub fn new() -> Self {
        let redeem_script = vec![OpTrue];
        let spk = pay_to_script_hash_script(&redeem_script);
        let signature_script = pay_to_script_hash_signature_script(redeem_script, Vec::new()).expect("funding redeem script fits");
        Self { spk, signature_script }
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

#[derive(Default)]
struct StageMetrics {
    transactions: usize,
    bytes: u64,
    total_bytes: u64,
    signature_bytes: usize,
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

    pub fn accept(&mut self, stage: &'static str, mut transaction: Transaction) -> Vec<Coin> {
        let params = &MAINNET_PARAMS;
        assert_eq!(transaction.version, TX_VERSION_TOCCATA);
        assert_eq!(transaction.subnetwork_id, SUBNETWORK_ID_NATIVE);
        assert_eq!(transaction.gas, 0);
        assert_eq!(transaction.lock_time, 0);
        assert!(!transaction.inputs.is_empty() && transaction.inputs.len() <= params.max_tx_inputs);
        assert!(!transaction.outputs.is_empty() && transaction.outputs.len() <= params.max_tx_outputs);
        assert_eq!(transaction.inputs.len(), if stage == "join" { 4 } else { 1 });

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
                && output.script_public_key.version() <= MAX_SCRIPT_PUBLIC_KEY_VERSION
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
        let mut script_units = 0;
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
            script_units += vm.used_script_units().0;
        }
        transaction.set_storage_mass(storage);
        transaction.finalize();

        let metrics = self.stages.entry(stage).or_default();
        metrics.transactions += 1;
        let bytes = transaction_estimated_serialized_size(&transaction);
        metrics.bytes = metrics.bytes.max(bytes);
        metrics.total_bytes += bytes;
        let signature_bytes = transaction.inputs.iter().map(|input| input.signature_script.len()).sum();
        metrics.signature_bytes = metrics.signature_bytes.max(signature_bytes);
        metrics.compute = metrics.compute.max(non_contextual.compute_mass);
        metrics.total_compute += non_contextual.compute_mass;
        metrics.transient = metrics.transient.max(non_contextual.transient_mass);
        metrics.total_transient += non_contextual.transient_mass;
        metrics.storage = metrics.storage.max(storage);
        metrics.script_units = metrics.script_units.max(script_units);
        metrics.total_script_units += script_units;
        metrics.fees += fee;

        for outpoint in spent {
            self.unspent.remove(&outpoint);
        }
        transaction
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
            .collect()
    }

    pub fn report(&self) {
        println!(
            "stage           count  max bytes  max sigscript  max compute  max transient  max storage  max transaction units  total sompi fees"
        );
        for (stage, metrics) in &self.stages {
            println!(
                "{stage:15} {:>5} {:>10} {:>14} {:>12} {:>14} {:>12} {:>22} {:>17}",
                metrics.transactions,
                metrics.bytes,
                metrics.signature_bytes,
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
