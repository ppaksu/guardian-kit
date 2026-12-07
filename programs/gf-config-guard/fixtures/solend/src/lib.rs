//! Test-only lending-market ABI fixture. This is not the Save/Solend program.
#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (tag, rest) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let mut iter = accounts.iter();
    let state = next_account_info(&mut iter)?;
    if state.owner != program_id || !state.is_writable || state.data_len() != 290 {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut bytes = state.try_borrow_mut_data()?;
    match tag {
        0 if rest.len() == 64 && bytes[0] == 0 => {
            let owner = Pubkey::new_from_array(rest[..32].try_into().unwrap());
            if owner == Pubkey::default() {
                return Err(ProgramError::InvalidArgument);
            }
            bytes[0] = 1;
            bytes[2..34].copy_from_slice(owner.as_ref());
        }
        1 if bytes[0] == 1 => {
            let signer = next_account_info(&mut iter)?;
            if !signer.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if rest.len() != 81 + usize::from(rest.get(48) == Some(&1)) * 32 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let new_owner = Pubkey::new_from_array(rest[..32].try_into().unwrap());
            let window = u64::from_le_bytes(rest[32..40].try_into().unwrap());
            let cap = u64::from_le_bytes(rest[40..48].try_into().unwrap());
            if bytes[2..34] == signer.key.to_bytes() {
                if new_owner == Pubkey::default() || window == 0 {
                    return Err(ProgramError::InvalidArgument);
                }
                let risk_offset = if rest[48] == 1 { 81 } else { 49 };
                bytes[2..34].copy_from_slice(new_owner.as_ref());
                if bytes[162..170] != cap.to_le_bytes() || bytes[170..178] != window.to_le_bytes() {
                    bytes[162..170].copy_from_slice(&cap.to_le_bytes());
                    bytes[170..178].copy_from_slice(&window.to_le_bytes());
                    bytes[178..218].fill(0);
                }
                if rest[48] == 1 {
                    bytes[218..250].copy_from_slice(&rest[49..81]);
                } else {
                    bytes[218..250].fill(0);
                }
                bytes[250..282].copy_from_slice(&rest[risk_offset..risk_offset + 32]);
            } else if bytes[250..282] == signer.key.to_bytes() {
                if window == 0 || cap != 0 {
                    return Err(ProgramError::InvalidArgument);
                }
                bytes[162..170].copy_from_slice(&cap.to_le_bytes());
                bytes[170..178].copy_from_slice(&window.to_le_bytes());
                bytes[178..218].fill(0);
            } else {
                return Err(ProgramError::MissingRequiredSignature);
            }
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    Ok(())
}
