//  Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// fn main() {
//     password_manager_backend_lib::run()
// }

// Import functions from lib.rs
use password_manager_backend_lib::{derive_master_key, encrypt_vault_item, check_password_expiry};

fn main() {
     password_manager_backend_lib::run()
}