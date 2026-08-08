use crate::protocol::{BlockStatement, FlockrootBlockProof, verify_block};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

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
        let Some(expected) = parse_expected(statements) else {
            return false;
        };
        let Ok(proof) = crate::wire::decode::<FlockrootBlockProof>(proof) else {
            return false;
        };
        verify_block(&expected, &proof).is_ok()
    }))
    .unwrap_or(false)
}

fn parse_expected(bytes: &[u8]) -> Option<Vec<BlockStatement>> {
    let count = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
    if bytes.len() != 4 + count.checked_mul(128)? {
        return None;
    }
    let mut expected = Vec::with_capacity(count);
    for item in bytes[4..].chunks_exact(128) {
        expected.push(BlockStatement {
            output_key: item[0..32].try_into().ok()?,
            message: item[32..64].try_into().ok()?,
            output_signature: item[64..128].try_into().ok()?,
        });
    }
    Some(expected)
}
