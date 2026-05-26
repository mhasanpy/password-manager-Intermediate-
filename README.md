# password-manager-Intermediate-
Concepts: Encryption, hashing, secrets, cryptography
# 🔐 Password Manager (Intermediate)

[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)
[![Cryptography](https://img.shields.io/badge/Cryptography-Fernet-green.svg)](https://cryptography.io/)
[![Security](https://img.shields.io/badge/Security-AES128-red.svg)](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard)
[![GitHub license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A **secure, production-ready password manager** built with Python, featuring military-grade encryption, master password protection, and cryptographically secure password generation. This is **Project 4** in my Python exercises series, demonstrating intermediate security concepts.

## 🎯 Purpose

Store and manage all your passwords securely in one place with **encryption at rest**. Unlike basic CRUD apps, this application implements real-world security patterns including key management, salted hashing, and secure random number generation.

## ✨ Features

### 🔒 Core Security
- **Master Password Protection** – SHA-256 hashed authentication (never stored in plaintext)
- **Fernet Encryption (AES-128)** – Industry-standard symmetric encryption for stored passwords
- **3-Attempt Lockout** – Prevents brute-force attacks on master password
- **Cryptographically Secure RNG** – Uses Python's `secrets` module, not `random`
- **Key Validation** – Corrupted key detection and automatic recovery

### 📝 Password Management
- **Add Passwords** – Store service name, username, encrypted password, and notes
- **Retrieve Passwords** – Decrypt and display on-demand with master authentication
- **List Services** – View all stored service names (passwords never exposed)
- **Update/Delete** – Full CRUD with confirmation prompts
- **Duplicate Prevention** – Warns before overwriting existing service entries

### 🎲 Smart Features
- **Auto-Generate Strong Passwords** – 16-character random passwords with special characters
- **Input Validation** – Prevents empty service names or passwords
- **JSON Error Handling** – Graceful recovery from corrupted data files

## 🧠 Advanced Concepts Covered

This project demonstrates **intermediate to advanced** Python security concepts:

| Concept | Implementation | Why It Matters |
|---------|----------------|----------------|
| **Symmetric Encryption** | Fernet (AES-128) | Encrypts passwords so they're unreadable without the key |
| **Cryptographic Hashing** | SHA-256 | Securely verifies master password without storing it |
| **Secure Random Generation** | Python `secrets` module | Prevents predictable password generation |
| **Key Management** | Separate `secret.key` file | Decouples encryption key from encrypted data |
| **Base64 Encoding** | Automatic with Fernet | Ensures encrypted data is safely stored in JSON |
| **Exception Handling** | `try/except` for file/JSON errors | Prevents crashes from corrupted files |
| **OOP Architecture** | `PasswordManager` class with 12+ methods | Clean, modular, maintainable code |

## 🚀 How to Run

### Prerequisites
```bash
pip install cryptography




🔐 PASSWORD MANAGER
1. Add New Password
2. Retrieve Password
3. List All Services
4. Delete Password
5. Generate Strong Password
6. Exit




Service name: GitHub

🔓 Password for 'GitHub':
Username: mhasanpy@github.com
Password: K9#mQ2$xLp!7vR&w
Notes: Personal GitHub account
