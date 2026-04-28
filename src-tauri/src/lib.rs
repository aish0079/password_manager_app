use tauri::{AppHandle, Manager};
use argon2::{Argon2, PasswordHash, PasswordVerifier, Params, Version, Algorithm};
use chacha20poly1305::{aead::{Aead, KeyInit}, XChaCha20Poly1305, XNonce};
use zeroize::Zeroize;
use chrono::{Utc, Duration};

// 1. MEMORY PROTECTION: When this struct is dropped, RAM is wiped with 0s.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SecureMemory {
    pub master_key: Vec<u8>,
}

/// Derives a master key from a password using Argon2id
#[tauri::command]
pub fn derive_master_key(app: AppHandle, master_password: String, user_salt: String) -> Result<Vec<u8>, String> {
    // 1. Configure the Argon2id Parameters (The "Cost")
    app.emit("key_derived", "Master key derivation Started").unwrap();
    // These match the modern memory-hard standards we discussed.
    let m_cost = 65536; // Memory size in KB (64 MB)
    let t_cost = 3;     // Number of iterations (Time cost)
    let p_cost = 1;     // Degree of parallelism (Threads)
    let output_len = 32; // We NEED exactly 32 bytes for XChaCha20

    let params = match Params::new(m_cost, t_cost, p_cost, Some(output_len)) {
        Ok(p) => p,
        Err(_) => return Err("Failed to create Argon2 parameters".into()),
    };

    // 2. Initialize the Argon2 Engine
    // We explicitly specify Algorithm::Argon2id
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    // 3. Prepare the Output Buffer
    // This empty array will hold the final 32-byte mathematical key
    let mut derived_key = vec![0u8; output_len];

    // 4. Perform the Heavy Math
    // We hash the password combined with the salt, and write the result into our buffer
    match argon2.hash_password_into(
        master_password.as_bytes(),
        user_salt.as_bytes(),
        &mut derived_key
    ) {
        Ok(_) => Ok(derived_key),
        Err(_) => Err("Key derivation failed".into()),
    }
}
/// Encrypts a vault item using XChaCha20Poly1305
#[tauri::command]
pub fn encrypt_vault_item(app: AppHandle, plain_text: String, derived_key: Vec<u8>) -> Result<Vec<u8>, String> {
    app.emit("vault_encrypted", "Vault item encrypted").unwrap();

    let key = chacha20poly1305::Key::from_slice(&derived_key);
    let cipher = XChaCha20Poly1305::new(key);
    
    // In production, generate a cryptographically secure random nonce
    let nonce = XNonce::from_slice(b"extra_long_unique_nonce_12345678");
    
    match cipher.encrypt(nonce, plain_text.as_bytes()) {
        Ok(ciphertext) => Ok(ciphertext),
        Err(_) => Err("Encryption failed".into()),
    }
}

/// Checks if a password has expired (older than 60 days)
#[tauri::command]
pub fn check_password_expiry(app: AppHandle, last_changed_timestamp: i64) -> bool {
    app.emit("expiry_checked", "Password expiry checked").unwrap();

    let last_changed = chrono::DateTime::from_timestamp(last_changed_timestamp, 0).unwrap();
    let now = Utc::now();
    let sixty_days = Duration::days(60); // 2 months

    now.signed_duration_since(last_changed) > sixty_days
}
