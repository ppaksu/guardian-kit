//! Reference DeFi administration interface for localnet integration only.
//! Not a production vault or an adapter for an existing protocol.
#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const STATE_LEN: usize = 138;
pub const STATE_TAG: u8 = 0xB1;

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let mut it = accounts.iter();
    let state = next_account_info(&mut it)?;
    if state.owner != program_id || !state.is_writable || state.data_len() != STATE_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut bytes = state.try_borrow_mut_data()?;
    if tag == 0 {
        let admin = next_account_info(&mut it)?;
        if !admin.is_signer || rest.len() != 0 || bytes[0] != 0 || *admin.key == Pubkey::default() {
            return Err(ProgramError::InvalidArgument);
        }
        bytes.fill(0);
        bytes[0] = STATE_TAG;
        bytes[1..33].copy_from_slice(admin.key.as_ref());
        msg!("gf-defi-demo: initialized");
        return Ok(());
    }
    if bytes[0] != STATE_TAG {
        return Err(ProgramError::UninitializedAccount);
    }
    let admin = next_account_info(&mut it)?;
    if !admin.is_signer || bytes[1..33] != admin.key.to_bytes() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    match tag {
        1 if rest.len() == 32 => {
            if rest == Pubkey::default().as_ref() {
                return Err(ProgramError::InvalidArgument);
            }
            bytes[1..33].copy_from_slice(rest);
        }
        2 if rest.len() == 32 => {
            if rest == Pubkey::default().as_ref() {
                return Err(ProgramError::InvalidArgument);
            }
            bytes[33] = 1;
            bytes[34..66].copy_from_slice(rest);
        }
        3 if rest.len() == 32 => {
            if rest == Pubkey::default().as_ref() {
                return Err(ProgramError::InvalidArgument);
            }
            bytes[66..98].copy_from_slice(rest);
        }
        4 if rest.len() == 8 => {
            let cap = u64::from_le_bytes(rest.try_into().unwrap());
            if cap == 0 {
                return Err(ProgramError::InvalidArgument);
            }
            bytes[98..106].copy_from_slice(rest);
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    Ok(())
}
