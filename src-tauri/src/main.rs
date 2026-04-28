// Import functions from lib.rs
use password_manager_app::{derive_master_key, encrypt_vault_item, check_password_expiry};
use tauri::Manager;
use io::stdin;

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            derive_master_key,
            encrypt_vault_item,
            check_password_expiry
        ])
        .setup (|app| {
            let app_handle = app.handle();
            app_handle.emit("app_started", "Tauri app initialized").unwrap();
            let master_password = "AishMish@123".to_string();
            let user_salt = "AM_T@3".to_string();
            match derive_master_key(app_handle.clone(), master_password, user_salt) {
                Ok(derived_key) => {
                    println!("Derived Master Key: {:?}", derived_key);
                    let plain_text = "Insta@Pass".to_string();
                    match encrypt_vault_item(app_handle.clone(), plain_text, derived_key) {
                        Ok(encrypted_item) => {
                            println!("Encrypted Vault Item: {:?}", encrypted_item);
                        },
                        Err(e) => {
                            println!("Error encrypting vault item: {}", e);
                        }
                    }
                },
                Err(e) => {
                    println!("Error deriving master key: {}", e);
                }
             }
             // Call check_password_expiry (provide a timestamp)
             println!("Entering last timestamp of password change...");
             let timestamp = stdin().read_line().trim().parse::<i64>().unwrap();
             let is_expired = check_password_expiry(app_handle.clone(), timestamp);
             println!("Password expired: {}", is_expired);  
             Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}