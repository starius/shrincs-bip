use crate::protocol::{BlockStatement, FlockrootBlockProof, verify_block};
use secp256k1::{Secp256k1, XOnlyPublicKey, schnorr::Signature};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

const KEY_SPEND_PAYLOAD_SIZE: usize = 96;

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
    let secp = Secp256k1::verification_only();
    let mut expected = Vec::with_capacity(wire.len());
    let mut previous_group = None;
    for statement in wire {
        if previous_group.is_some_and(|group| statement.group < group) {
            return None;
        }
        previous_group = Some(statement.group);
        if statement.payload.len() != KEY_SPEND_PAYLOAD_SIZE {
            return None;
        }
        let output_key = XOnlyPublicKey::from_byte_array(statement.output_key).ok()?;
        let signature: [u8; 64] = statement.payload[..64].try_into().ok()?;
        output_key
            .verify(
                &secp,
                &statement.message,
                &Signature::from_byte_array(signature),
            )
            .ok()?;
        expected.push(BlockStatement {
            output_key: statement.output_key,
            message: statement.message,
            signed_tweak: statement.payload[64..].try_into().ok()?,
        });
    }
    Some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recoverable::derive_key_pair;
    use secp256k1::Keypair;

    fn secret(value: u8) -> [u8; 32] {
        let mut secret = [0u8; 32];
        secret[31] = value;
        secret
    }

    fn signed_wire() -> WireStatement {
        let secp = Secp256k1::new();
        let keys = derive_key_pair(secret(3), secret(9)).unwrap();
        let message = [0x42; 32];
        let keypair = Keypair::from_secret_key(&secp, &keys.output_secret);
        let signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
        let mut payload = signature.to_byte_array().to_vec();
        payload.extend_from_slice(&keys.signed_tweak);
        WireStatement {
            group: 0,
            output_key: keys.output_key,
            message,
            payload,
        }
    }

    #[test]
    fn authenticates_bip340_signature_and_explicit_tweak() {
        let wire = [signed_wire()];
        let expected = authenticate_statements(&wire).unwrap();
        assert_eq!(expected[0].output_key, wire[0].output_key);
        assert_eq!(expected[0].signed_tweak, wire[0].payload[64..]);
    }

    #[test]
    fn rejects_signature_and_tweak_payload_mutations() {
        let mut wire = [signed_wire()];
        wire[0].payload[12] ^= 1;
        assert!(authenticate_statements(&wire).is_none());

        let mut wire = [signed_wire()];
        wire[0].payload.pop();
        assert!(authenticate_statements(&wire).is_none());
    }

    #[test]
    fn rejects_noncanonical_group_order() {
        let first = signed_wire();
        let mut second = signed_wire();
        second.group = 1;
        let mut third = signed_wire();
        third.group = 0;
        assert!(authenticate_statements(&[first, second, third]).is_none());
    }
}
