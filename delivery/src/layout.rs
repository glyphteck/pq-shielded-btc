//! Public wire dimensions shared with the no-std payment guest.
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MAX_ATTACHMENT: usize = 4096;
pub const MAX_CONTENT_TYPE: usize = 255;
pub const NONCE: usize = 24;
pub const MAC: usize = 16;
pub const OPENING: usize = 8 + 32;
pub const PLAINTEXT: usize = OPENING + 1 + 2 + MAX_CONTENT_TYPE + MAX_ATTACHMENT;
pub const MEMO_BYTES: usize = MLKEM768_CT_LEN + NONCE + PLAINTEXT + MAC;
