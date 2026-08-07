use crate::bridge::BridgeSetup;
use crate::shrincs::{ShrincsPublicKey, StatefulMetadata, StatefulSignature};
use crate::trace::{TraceResult, WiringConstraint, build_stateful_trace};
use anyhow::{Context, Result, ensure};
use flock_core::challenger::{Challenger, FsChallenger};
use flock_core::field::F128;
use flock_core::lincheck::{LincheckProof, build_eq_table, pack_z_lincheck_from_packed};
use flock_core::pcs::ligerito::LigeritoProfile;
use flock_core::pcs::{
    BatchOpeningProofLigerito, Commitment, DirectEqInd, PackedDirectClaim, PackedDirectClaimRef,
};
use flock_core::zerocheck::ZerocheckProof;
use serde::{Deserialize, Serialize};

const TRANSCRIPT_DOMAIN: &[u8] = b"flockroot-shrincs-stateful-v0";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchStatement {
    pub public_key: ShrincsPublicKey,
    #[serde(with = "crate::shrincs::hex_vec")]
    pub message: Vec<u8>,
    pub signature: StatefulSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WiringProof {
    pub rounds: Vec<(F128, F128)>,
    pub z_at_point: F128,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchProof {
    pub version: u8,
    pub metadata: Vec<StatefulMetadata>,
    pub compression_count: u32,
    pub commitment: Commitment,
    pub zerocheck: ZerocheckProof,
    pub lincheck: LincheckProof,
    pub wiring: WiringProof,
    pub pcs_open: BatchOpeningProofLigerito,
}

pub fn prove_batch(statements: &[BatchStatement]) -> Result<BatchProof> {
    prove_batch_with_profile(statements, LigeritoProfile::Fast)
}

pub fn prove_batch_with_profile(
    statements: &[BatchStatement],
    profile: LigeritoProfile,
) -> Result<BatchProof> {
    ensure!(!statements.is_empty(), "empty SHRINCS batch");
    let traces = statements
        .iter()
        .map(|statement| {
            build_stateful_trace(
                &statement.public_key,
                &statement.message,
                Some(&statement.signature),
                None,
            )
            .context("build stateful SHRINCS trace")
        })
        .collect::<Result<Vec<_>>>()?;
    let (compressions, constraints, metadata) = combine_traces(&traces)?;
    let compression_count: u32 = compressions
        .len()
        .try_into()
        .context("too many SHA-256 compressions")?;
    let setup = BridgeSetup::with_profile(compressions.len(), profile);
    let z_packed = setup.build_witness(&compressions);
    ensure!(
        setup.r1cs.satisfies_packed(&z_packed),
        "generated bridge witness does not satisfy R1CS"
    );

    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    bind_public_batch(&mut challenger, statements, &metadata);

    let a_packed = setup.r1cs.apply_a_packed(&z_packed);
    let b_packed = setup.r1cs.apply_b_packed(&z_packed);
    let z_lincheck = pack_z_lincheck_from_packed(&z_packed, setup.r1cs.m, setup.r1cs.k_log);
    let core = flock_prover::prover::prove_fast_core(
        &setup.r1cs,
        &setup.pcs_params,
        z_packed,
        a_packed,
        b_packed,
        z_lincheck,
        setup.r1cs.csc_lincheck_circuit(),
        &mut challenger,
    );

    challenger.observe_label(b"flockroot-wiring-v0");
    let rho = challenger.sample_f128();
    let (weights, target) = build_wiring_weights(core.z_packed.len(), &constraints, rho)?;
    let (wiring, wiring_point) =
        prove_wiring(weights, core.z_packed.clone(), target, &mut challenger);
    let wiring_eq = build_eq_table(&wiring_point);
    let wiring_claim = PackedDirectClaim {
        point: wiring_point,
        value: wiring.z_at_point,
        eq_ind: DirectEqInd::Dense(wiring_eq),
    };

    let lig_config = setup
        .pcs_params
        .ligerito_prover_config()
        .map_err(|error| anyhow::anyhow!("missing Ligerito prover configuration: {error}"))?;
    let ab_outer = quirky_outer(&core.ab.point);
    let c_outer = quirky_outer(&core.c.point);
    let pre_ab = core.s_hat_v_ab.as_deref();
    let pre_c = Some(core.s_hat_v_c.as_slice());
    let pcs_open = flock_core::pcs::open_batch_mixed_ligerito_with_precomputed_s_hat_v(
        core.z_packed,
        &core.prover_data,
        &core.commitment,
        &[ab_outer.as_slice(), c_outer.as_slice()],
        &[pre_ab, pre_c],
        std::slice::from_ref(&wiring_claim),
        &setup.r1cs.padding_spec(),
        &lig_config,
        &mut challenger,
    );

    Ok(BatchProof {
        version: 0,
        metadata,
        compression_count,
        commitment: core.commitment,
        zerocheck: core.zc_proof,
        lincheck: core.lc_proof,
        wiring,
        pcs_open,
    })
}

pub fn verify_batch(statements: &[BatchStatement], proof: &BatchProof) -> Result<()> {
    verify_batch_with_profile(statements, proof, LigeritoProfile::Fast)
}

pub fn verify_batch_with_profile(
    statements: &[BatchStatement],
    proof: &BatchProof,
    profile: LigeritoProfile,
) -> Result<()> {
    ensure!(
        proof.version == 0,
        "unsupported proof version {}",
        proof.version
    );
    ensure!(!statements.is_empty(), "empty SHRINCS batch");
    ensure!(
        statements.len() == proof.metadata.len(),
        "statement/metadata count mismatch"
    );

    let traces = statements
        .iter()
        .zip(&proof.metadata)
        .map(|(statement, metadata)| {
            build_stateful_trace(
                &statement.public_key,
                &statement.message,
                None,
                Some(metadata),
            )
            .context("rebuild public SHRINCS relation")
        })
        .collect::<Result<Vec<_>>>()?;
    let (compressions, constraints, metadata) = combine_traces(&traces)?;
    ensure!(metadata == proof.metadata, "proof metadata mismatch");
    ensure!(
        compressions.len() == proof.compression_count as usize,
        "compression count mismatch"
    );
    let setup = BridgeSetup::with_profile(compressions.len(), profile);
    ensure!(
        crate::wire::encode(&proof.commitment.params)? == crate::wire::encode(&setup.pcs_params)?,
        "unexpected Flock PCS parameters"
    );

    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    bind_public_batch(&mut challenger, statements, &proof.metadata);
    let (ab, c) = flock_core::verifier::verify_core(
        &setup.r1cs,
        &proof.zerocheck,
        &proof.lincheck,
        &proof.commitment,
        setup.r1cs.csc_lincheck_circuit(),
        &mut challenger,
    )
    .map_err(|error| anyhow::anyhow!("Flock R1CS verification failed: {error:?}"))?;

    challenger.observe_label(b"flockroot-wiring-v0");
    let rho = challenger.sample_f128();
    let (weights, target) = build_wiring_weights(
        1usize << (setup.r1cs.m - flock_core::pcs::LOG_PACKING),
        &constraints,
        rho,
    )?;
    let wiring_point = verify_wiring(&proof.wiring, weights, target, &mut challenger)?;

    let ab_outer = quirky_outer(&ab.point);
    let c_outer = quirky_outer(&c.point);
    let wiring_ref = PackedDirectClaimRef {
        point: &wiring_point,
        value: proof.wiring.z_at_point,
    };
    let lig_config = setup
        .pcs_params
        .ligerito_verifier_config()
        .map_err(|error| anyhow::anyhow!("missing Ligerito verifier configuration: {error}"))?;
    flock_core::pcs::verify_opening_batch_ligerito_mixed(
        &proof.commitment,
        &[ab.value, c.value],
        &[ab.point.z_skip, c.point.z_skip],
        &[ab_outer.as_slice(), c_outer.as_slice()],
        std::slice::from_ref(&wiring_ref),
        &proof.pcs_open,
        &lig_config,
        &mut challenger,
    )
    .map_err(|error| anyhow::anyhow!("Flock PCS verification failed: {error:?}"))?;
    Ok(())
}

fn combine_traces(
    traces: &[TraceResult],
) -> Result<(
    Vec<crate::trace::Compression>,
    Vec<WiringConstraint>,
    Vec<StatefulMetadata>,
)> {
    let mut compressions = Vec::new();
    let mut constraints = Vec::new();
    let mut metadata = Vec::with_capacity(traces.len());
    for trace in traces {
        let offset: u32 = compressions
            .len()
            .try_into()
            .context("compression offset overflow")?;
        compressions.extend_from_slice(&trace.compressions);
        constraints.extend(
            trace
                .constraints
                .iter()
                .cloned()
                .map(|constraint| offset_constraint(constraint, offset)),
        );
        metadata.push(trace.metadata.clone());
    }
    Ok((compressions, constraints, metadata))
}

fn offset_constraint(constraint: WiringConstraint, offset: u32) -> WiringConstraint {
    let shift = |mut position: crate::trace::BridgePosition| {
        position.compression += offset;
        position
    };
    match constraint {
        WiringConstraint::Equal(a, b) => WiringConstraint::Equal(shift(a), shift(b)),
        WiringConstraint::Constant(position, value) => {
            WiringConstraint::Constant(shift(position), value)
        }
    }
}

fn bind_public_batch(
    challenger: &mut impl Challenger,
    statements: &[BatchStatement],
    metadata: &[StatefulMetadata],
) {
    challenger.observe_label(b"flockroot-public-batch-v0");
    challenger.observe_bytes(&(statements.len() as u64).to_le_bytes());
    for (statement, metadata) in statements.iter().zip(metadata) {
        challenger.observe_bytes(&statement.public_key.to_bytes());
        challenger.observe_bytes(&(statement.message.len() as u64).to_le_bytes());
        challenger.observe_bytes(&statement.message);
        challenger.observe_bytes(&metadata.leaf_index.to_be_bytes());
        challenger.observe_bytes(&metadata.counter.to_be_bytes());
        challenger.observe_bytes(&[metadata.leaf_depth]);
        challenger.observe_bytes(&metadata.grind_digest);
    }
}

fn build_wiring_weights(
    word_count: usize,
    constraints: &[WiringConstraint],
    rho: F128,
) -> Result<(Vec<F128>, F128)> {
    ensure!(
        word_count.is_power_of_two(),
        "witness word count is not a power of two"
    );
    let mut weights = vec![F128::ZERO; word_count];
    let mut target = F128::ZERO;
    let mut coefficient = F128::ONE;
    for constraint in constraints {
        match *constraint {
            WiringConstraint::Equal(a, b) => {
                let a = a.word_index();
                let b = b.word_index();
                ensure!(
                    a < word_count && b < word_count,
                    "wiring position out of range"
                );
                weights[a] += coefficient;
                weights[b] += coefficient;
            }
            WiringConstraint::Constant(position, value) => {
                let position = position.word_index();
                ensure!(position < word_count, "constant position out of range");
                weights[position] += coefficient;
                target += coefficient
                    * F128 {
                        lo: u64::from(value),
                        hi: 0,
                    };
            }
        }
        coefficient *= rho;
    }
    Ok((weights, target))
}

fn prove_wiring(
    mut weights: Vec<F128>,
    mut witness: Vec<F128>,
    target: F128,
    challenger: &mut impl Challenger,
) -> (WiringProof, Vec<F128>) {
    assert_eq!(weights.len(), witness.len());
    assert!(weights.len().is_power_of_two());
    let honest = weights
        .iter()
        .zip(&witness)
        .fold(F128::ZERO, |sum, (&w, &z)| sum + w * z);
    assert_eq!(honest, target, "SHRINCS trace violates a wiring constraint");

    let rounds_count = weights.len().trailing_zeros() as usize;
    let mut rounds = Vec::with_capacity(rounds_count);
    let mut sampled = Vec::with_capacity(rounds_count);
    for _ in 0..rounds_count {
        let half = weights.len() / 2;
        let mut q1 = F128::ZERO;
        let mut qinf = F128::ZERO;
        for i in 0..half {
            let (w0, w1) = (weights[i], weights[i + half]);
            let (z0, z1) = (witness[i], witness[i + half]);
            q1 += w1 * z1;
            qinf += (w1 + w0) * (z1 + z0);
        }
        challenger.observe_f128(q1);
        challenger.observe_f128(qinf);
        let r = challenger.sample_f128();
        for i in 0..half {
            let w0 = weights[i];
            let w1 = weights[i + half];
            let z0 = witness[i];
            let z1 = witness[i + half];
            weights[i] = w0 + r * (w1 + w0);
            witness[i] = z0 + r * (z1 + z0);
        }
        weights.truncate(half);
        witness.truncate(half);
        rounds.push((q1, qinf));
        sampled.push(r);
    }
    let mut point = vec![F128::ZERO; rounds_count];
    for (round, r) in sampled.into_iter().enumerate() {
        point[rounds_count - 1 - round] = r;
    }
    (
        WiringProof {
            rounds,
            z_at_point: witness[0],
        },
        point,
    )
}

fn verify_wiring(
    proof: &WiringProof,
    weights: Vec<F128>,
    target: F128,
    challenger: &mut impl Challenger,
) -> Result<Vec<F128>> {
    let rounds_count = weights.len().trailing_zeros() as usize;
    ensure!(
        proof.rounds.len() == rounds_count,
        "wrong wiring sumcheck round count"
    );
    let mut claim = target;
    let mut sampled = Vec::with_capacity(rounds_count);
    for &(q1, qinf) in &proof.rounds {
        challenger.observe_f128(q1);
        challenger.observe_f128(qinf);
        let r = challenger.sample_f128();
        let q0 = claim + q1;
        let linear = q0 + q1 + qinf;
        claim = qinf * r * r + linear * r + q0;
        sampled.push(r);
    }
    let mut point = vec![F128::ZERO; rounds_count];
    for (round, r) in sampled.into_iter().enumerate() {
        point[rounds_count - 1 - round] = r;
    }
    let weight_at_point = evaluate_mle(weights, &point);
    ensure!(
        claim == weight_at_point * proof.z_at_point,
        "wiring sumcheck final check failed"
    );
    Ok(point)
}

fn evaluate_mle(mut values: Vec<F128>, point: &[F128]) -> F128 {
    assert_eq!(values.len(), 1usize << point.len());
    for &r in point.iter().rev() {
        let half = values.len() / 2;
        for i in 0..half {
            let low = values[i];
            let high = values[i + half];
            values[i] = low + r * (high + low);
        }
        values.truncate(half);
    }
    values[0]
}

fn quirky_outer(point: &flock_core::lincheck::QuirkyPoint) -> Vec<F128> {
    let mut outer = Vec::with_capacity(point.x_inner_rest.len() + point.x_outer.len());
    outer.extend_from_slice(&point.x_inner_rest);
    outer.extend_from_slice(&point.x_outer);
    outer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiring_sumcheck_roundtrip() {
        let mut challenger = FsChallenger::new(b"wiring-test");
        let witness = (0..16).map(|i| F128 { lo: i, hi: 0 }).collect::<Vec<_>>();
        let weights = (0..16)
            .map(|i| F128 {
                lo: i * 3 + 1,
                hi: 0,
            })
            .collect::<Vec<_>>();
        let target = weights
            .iter()
            .zip(&witness)
            .fold(F128::ZERO, |sum, (&w, &z)| sum + w * z);
        let (proof, point) = prove_wiring(weights.clone(), witness, target, &mut challenger);
        let mut verifier = FsChallenger::new(b"wiring-test");
        let verified = verify_wiring(&proof, weights, target, &mut verifier).unwrap();
        assert_eq!(point, verified);
    }
}
