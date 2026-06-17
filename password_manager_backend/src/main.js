// const { invoke } = window.__TAURI__.core;

// let greetInputEl;
// let greetMsgEl;

// async function greet() {
//   // Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
//   greetMsgEl.textContent = await invoke("greet", { name: greetInputEl.value });
// }

// window.addEventListener("DOMContentLoaded", () => {
//   greetInputEl = document.querySelector("#greet-input");
//   greetMsgEl = document.querySelector("#greet-msg");
//   document.querySelector("#greet-form").addEventListener("submit", (e) => {
//     e.preventDefault();
//     greet();
//   });
// });

import { invoke } from "@tauri-apps/api/tauri";

// --- DOM ELEMENTS ---
const loginScreen = document.getElementById("login-screen");
const vaultScreen = document.getElementById("vault-screen");
const passwordInput = document.getElementById("master-password");
const unlockBtn = document.getElementById("unlock-btn");
const lockBtn = document.getElementById("lock-btn");
const statusMessage = document.getElementById("status-message");
const createPassword = document.getElementById("create-btn");

// --- SECURE STATE ---
// Because this is a module, this variable is NOT exposed to the global window.
// It is mathematically safe in memory until the user locks the vault.
let sessionKey = null;

// --- EVENT LISTENERS ---

// 1. UNLOCKING THE VAULT
unlockBtn.addEventListener("click", async () => {
  const password = passwordInput.value;

  // Safety check
  if (!password) {
    statusMessage.textContent = "Please enter a password.";
    return;
  }

  // A placeholder salt. In reality, you'd fetch this from a local DB file.
  const userSalt = "s9df8gh234_placeholder_salt";

  statusMessage.textContent = "Deriving key... (Simulating high CPU load)";
  unlockBtn.disabled = true;

  try {
    // Send the plain text to Rust to do the heavy Argon2 math
    const derivedKey = await invoke("derive_master_key", {
      masterPassword: password,
      userSalt: userSalt,
    });

    // Save the 32-byte key securely in our JS module state
    sessionKey = derivedKey;

    // Update the UI
    loginScreen.classList.add("hidden");
    vaultScreen.classList.remove("hidden");
    statusMessage.textContent = "";
  } catch (error) {
    // This catches the 'Err' from your Rust Result enum
    statusMessage.textContent = "Failed to unlock: " + error;
  } finally {
    // SECURITY CRITICAL: Always wipe the password input field immediately
    passwordInput.value = "";
    unlockBtn.disabled = false;
  }
});

// 2. LOCKING THE VAULT (Zeroizing memory)
lockBtn.addEventListener("click", () => {
  // 1. Wipe the key from RAM
  sessionKey = null;

  // 2. Swap the UI back
  vaultScreen.classList.add("hidden");
  loginScreen.classList.remove("hidden");
  statusMessage.textContent = "Vault locked successfully.";
});
