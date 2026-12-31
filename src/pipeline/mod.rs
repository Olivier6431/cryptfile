pub mod archive;
pub mod decrypt;
pub mod encrypt;
pub mod limits;
pub mod output;
pub mod verify;

pub use decrypt::{DecryptConfig, Integrity, Unreadable, check_integrity, decrypt};
pub use encrypt::{EncryptConfig, encrypt, encrypt_dir};
pub use verify::{
    CAN_DELETE_VERIFIED, Verified, ensure_can_delete, ensure_keyfiles_outside, verify_decrypted,
    verify_encrypted,
};
