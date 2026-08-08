use crate::cisa::{
    CisaMessage, HalfAggregateSignature, full_recover_key, full_verify, half_recover_key,
    half_verify,
};
use crate::protocol::{BlockStatement, FlockrootBlockProof, verify_block};
use crate::recoverable::recover_public_key;
use secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

const FULL_CISA_MARKER: u8 = 0x04;
const HALF_CISA_MARKER: u8 = 0x05;
const NEGATED_MARKER_BIT: u8 = 0x80;

#[derive(Debug)]
struct WireStatement {
    group: u32,
    output_key: [u8; 32],
    message: [u8; 32],
    payload: Vec<u8>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn flockroot_verify_block(
    statements: *const u8,
    statements_len: usize,
    proof: *const u8,
    proof_len: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if statements.is_null() || proof.is_null() {
            return false;
        }
        // SAFETY: the caller promises both buffers remain readable for this call.
        let statements = unsafe { slice::from_raw_parts(statements, statements_len) };
        // SAFETY: same contract as above.
        let proof = unsafe { slice::from_raw_parts(proof, proof_len) };
        let Some(wire) = parse_wire(statements) else {
            return false;
        };
        let Some(expected) = authenticate_statements(&wire) else {
            return false;
        };
        let Ok(proof) = crate::wire::decode::<FlockrootBlockProof>(proof) else {
            return false;
        };
        verify_block(&expected, &proof).is_ok()
    }))
    .unwrap_or(false)
}

fn parse_wire(bytes: &[u8]) -> Option<Vec<WireStatement>> {
    let count = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
    let mut cursor = 4usize;
    let mut statements = Vec::with_capacity(count);
    for _ in 0..count {
        let group = u32::from_le_bytes(bytes.get(cursor..cursor + 4)?.try_into().ok()?);
        cursor += 4;
        let output_key = bytes.get(cursor..cursor + 32)?.try_into().ok()?;
        cursor += 32;
        let message = bytes.get(cursor..cursor + 32)?.try_into().ok()?;
        cursor += 32;
        let payload_len =
            u32::from_le_bytes(bytes.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
        cursor += 4;
        let payload = bytes
            .get(cursor..cursor.checked_add(payload_len)?)?
            .to_vec();
        cursor += payload_len;
        statements.push(WireStatement {
            group,
            output_key,
            message,
            payload,
        });
    }
    (cursor == bytes.len()).then_some(statements)
}

fn authenticate_statements(wire: &[WireStatement]) -> Option<Vec<BlockStatement>> {
    let mut expected = Vec::with_capacity(wire.len());
    let mut start = 0usize;
    while start < wire.len() {
        let group = wire[start].group;
        let mut end = start + 1;
        while end < wire.len() && wire[end].group == group {
            end += 1;
        }
        if wire[end..].iter().any(|statement| statement.group == group) {
            return None;
        }
        authenticate_group(&wire[start..end], &mut expected)?;
        start = end;
    }
    Some(expected)
}

fn authenticate_group(group: &[WireStatement], expected: &mut Vec<BlockStatement>) -> Option<()> {
    if group.iter().all(|statement| statement.payload.len() == 64) {
        for statement in group {
            let signature: [u8; 64] = statement.payload.as_slice().try_into().ok()?;
            let recovered =
                recover_public_key(&statement.output_key, &statement.message, &signature).ok()?;
            let (internal, parity) = recovered.x_only_public_key();
            expected.push(BlockStatement {
                output_key: statement.output_key,
                message: statement.message,
                internal_key: internal.serialize(),
                output_negated: parity == Parity::Odd,
            });
        }
        return Some(());
    }

    let marker = group.first()?.payload.last().copied()? & !NEGATED_MARKER_BIT;
    if marker != FULL_CISA_MARKER && marker != HALF_CISA_MARKER {
        return None;
    }
    if group.iter().any(|statement| {
        statement
            .payload
            .last()
            .copied()
            .map(|byte| byte & !NEGATED_MARKER_BIT)
            != Some(marker)
    }) {
        return None;
    }

    let messages = group
        .iter()
        .map(|statement| CisaMessage {
            label: statement.output_key,
            message: statement.message,
        })
        .collect::<Vec<_>>();
    let carrier = group
        .iter()
        .enumerate()
        .filter(|(_, statement)| statement.payload.len() != 33)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if carrier.len() != 1 {
        return None;
    }
    let carrier = carrier[0];
    let mut keys = Vec::with_capacity(group.len());
    for (index, statement) in group.iter().enumerate() {
        if index == carrier {
            keys.push(None);
            continue;
        }
        let x: [u8; 32] = statement.payload.get(..32)?.try_into().ok()?;
        let x = XOnlyPublicKey::from_byte_array(x).ok()?;
        keys.push(Some(PublicKey::from_x_only_public_key(x, Parity::Even)));
    }

    let recovered = if marker == FULL_CISA_MARKER {
        if group[carrier].payload.len() != 65 {
            return None;
        }
        let signature: [u8; 64] = group[carrier].payload[..64].try_into().ok()?;
        let recovered = full_recover_key(&messages, &keys, &signature, carrier).ok()?;
        let mut complete = keys.clone();
        complete[carrier] = Some(recovered);
        let complete = complete.into_iter().collect::<Option<Vec<_>>>()?;
        if !full_verify(&messages, &complete, &signature).ok()? {
            return None;
        }
        recovered
    } else {
        let expected_len = group.len().checked_mul(32)?.checked_add(33)?;
        if group[carrier].payload.len() != expected_len {
            return None;
        }
        let public_nonces = group[carrier].payload[..32 * group.len()]
            .chunks_exact(32)
            .map(|nonce| nonce.try_into().ok())
            .collect::<Option<Vec<[u8; 32]>>>()?;
        let response = group[carrier].payload[32 * group.len()..32 * group.len() + 32]
            .try_into()
            .ok()?;
        let signature = HalfAggregateSignature {
            public_nonces,
            response,
        };
        let recovered = half_recover_key(&messages, &keys, &signature, carrier).ok()?;
        let mut complete = keys.clone();
        complete[carrier] = Some(recovered);
        let complete = complete.into_iter().collect::<Option<Vec<_>>>()?;
        if !half_verify(&messages, &complete, &signature).ok()? {
            return None;
        }
        recovered
    };
    if recovered.x_only_public_key().1 != Parity::Even {
        return None;
    }
    keys[carrier] = Some(recovered);

    for (statement, key) in group.iter().zip(keys) {
        let key = key?;
        expected.push(BlockStatement {
            output_key: statement.output_key,
            message: statement.message,
            internal_key: key.x_only_public_key().0.serialize(),
            output_negated: statement.payload.last().copied()? & NEGATED_MARKER_BIT != 0,
        });
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cisa::{full_sign, half_aggregate, half_sign};
    use crate::recoverable::{derive_key_pair, sign};
    use sha2::{Digest, Sha256};

    fn secret(value: u8) -> [u8; 32] {
        let mut secret = [0u8; 32];
        secret[31] = value;
        secret
    }

    fn cisa_messages(count: usize) -> Vec<CisaMessage> {
        (0..count)
            .map(|index| CisaMessage {
                label: Sha256::digest(format!("output-{index}")).into(),
                message: Sha256::digest(format!("message-{index}")).into(),
            })
            .collect()
    }

    fn cisa_wire(
        messages: &[CisaMessage],
        public_keys: &[PublicKey],
        carrier: usize,
        marker: u8,
        carrier_payload: Vec<u8>,
    ) -> Vec<WireStatement> {
        messages
            .iter()
            .zip(public_keys)
            .enumerate()
            .map(|(index, (message, public_key))| {
                let output_negated = index % 2 == 1;
                let marker = marker
                    | if output_negated {
                        NEGATED_MARKER_BIT
                    } else {
                        0
                    };
                let payload = if index == carrier {
                    let mut payload = carrier_payload.clone();
                    payload.push(marker);
                    payload
                } else {
                    let mut payload = public_key.x_only_public_key().0.serialize().to_vec();
                    payload.push(marker);
                    payload
                };
                WireStatement {
                    group: 7,
                    output_key: message.label,
                    message: message.message,
                    payload,
                }
            })
            .collect()
    }

    #[test]
    fn authenticates_an_ordinary_recoverable_signature() {
        let keys = derive_key_pair(secret(3), secret(9)).unwrap();
        let message = [0x42; 32];
        let signature = sign(&keys, &message, &[0; 32]).unwrap();
        let wire = [WireStatement {
            group: 0,
            output_key: keys.output_key,
            message,
            payload: signature.to_vec(),
        }];
        let expected = authenticate_statements(&wire).unwrap();
        assert_eq!(
            expected[0].internal_key,
            keys.effective_internal_key
                .x_only_public_key()
                .0
                .serialize()
        );
        assert_eq!(
            expected[0].output_negated,
            keys.output_parity == Parity::Odd
        );
    }

    #[test]
    fn authenticates_full_cisa_and_rejects_a_changed_signature() {
        let messages = cisa_messages(4);
        let secrets = (1..=4).map(secret).collect::<Vec<_>>();
        let (signature, public_keys) = full_sign(&secrets, &messages).unwrap();
        let mut wire = cisa_wire(
            &messages,
            &public_keys,
            2,
            FULL_CISA_MARKER,
            signature.to_vec(),
        );
        let expected = authenticate_statements(&wire).unwrap();
        assert_eq!(expected.len(), 4);
        assert!(expected[1].output_negated);
        wire[2].payload[40] ^= 1;
        assert!(authenticate_statements(&wire).is_none_or(|changed| changed != expected));
    }

    #[test]
    fn authenticates_half_cisa_and_rejects_a_changed_nonce() {
        let messages = cisa_messages(4);
        let signed = (1..=4)
            .map(secret)
            .zip(messages.iter().copied())
            .map(|(secret, message)| half_sign(secret, message).unwrap())
            .collect::<Vec<_>>();
        let signatures = signed.iter().map(|item| item.0).collect::<Vec<_>>();
        let public_keys = signed.iter().map(|item| item.1).collect::<Vec<_>>();
        let aggregate = half_aggregate(&messages, &signatures).unwrap();
        let mut carrier_payload = aggregate.public_nonces.concat();
        carrier_payload.extend_from_slice(&aggregate.response);
        let mut wire = cisa_wire(
            &messages,
            &public_keys,
            1,
            HALF_CISA_MARKER,
            carrier_payload,
        );
        let expected = authenticate_statements(&wire).unwrap();
        assert_eq!(expected.len(), 4);
        wire[1].payload[0] ^= 1;
        assert!(authenticate_statements(&wire).is_none_or(|changed| changed != expected));
    }
}
