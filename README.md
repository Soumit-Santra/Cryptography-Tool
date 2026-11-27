# 🔐 Cryptography Tool

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Cross--Platform-green)
![Education](https://img.shields.io/badge/Purpose-Educational%20Only-orange)
![Security](https://img.shields.io/badge/Security-Research%20Only-red)

**Created by Soumit Santra — Educational Cryptography & Cryptanalysis Tool**  
© 2026 Soumit Santra. All rights reserved.

---

## ⚠️ CRITICAL LEGAL & ETHICAL NOTICE

> **THIS TOOL IS STRICTLY FOR EDUCATIONAL AND AUTHORIZED RESEARCH ONLY!**
>
> - **DO NOT USE** for illegal activities, unauthorized access, or malicious purposes
> - **OBTAIN EXPLICIT PERMISSION** before testing on any systems you don't own
> - **CRYPTANALYSIS TOOLS** are for learning purposes and authorized security research only
> - **THE AUTHOR IS NOT RESPONSIBLE** for misuse, damages, or illegal activities
> - **SOME TECHNIQUES** may be illegal in your jurisdiction — check local laws

**Ethical Use Only:**
- Educational learning and understanding cryptographic concepts
- Authorized security research and penetration testing
- Academic coursework and research projects
- Personal skill development in controlled environments
- **Never use against systems without explicit written permission**

---

## 📚 Educational Purpose

This tool is designed to help students, researchers, and security professionals understand:
- Classical cipher mechanisms and their vulnerabilities
- Modern cryptographic implementations
- Cryptanalysis techniques and their limitations
- Security analysis methodologies
- The evolution from classical to modern cryptography

---

## ✨ Features

### 🏛️ Classical Ciphers
- **Caesar Cipher** - Enhanced with extended character set
- **Vigenère Cipher** - Polyalphabetic substitution
- **Playfair Cipher** - Digraph substitution cipher
- **Rail Fence Cipher** - Zigzag transposition
- **Atbash Cipher** - Alphabet reversal
- **ROT13** - Simple letter rotation

### 🔤 Encoding/Decoding
- **Base64** encoding and decoding
- **Hexadecimal** conversion
- **Binary** representation
- **Morse Code** translation

### 🔐 Modern Cryptography
- **Fernet** symmetric encryption (AES-based)
- **RSA** asymmetric encryption and key generation
- **Elliptic Curve Cryptography (ECC)** (`secp256k1`, `secp256r1`, `secp384r1`, `secp521r1` keygen, sign, verify)
- **Digital Signatures** (`RSA`, `ECDSA`, `EdDSA`)
- **HMAC** (Message Authentication Code using SHA-256 / SHA-512)
- **Password-based Encryption** (`PBKDF2`, `Scrypt`, `Argon2`)
- **Key Exchange Protocol** (`ECDH`, RFC 3526 2048-bit `DH`)

### 🔍 Analysis Tools
- **Frequency Analysis** with visualization
- **Language Detection** using statistical methods
- **Chi-squared Analysis** for cipher identification
- **Entropy Analysis** for randomness testing
- **N-gram Analysis** for pattern recognition
- **Index of Coincidence** calculations
- **Text Statistics**

### 🛠️ Cryptanalysis (Educational)
- **Caesar Brute Force** with language scoring
- **Vigenère Key Length** estimation
- **Kasiski Examination** for repeated sequences
- **Statistical Cipher Identification**
- **Markov Chain Analysis**
- **Dictionary Attack** (weak SHA-256 Fernet demo vs randomized RSA-OAEP)
- **Side-channel Simulation** (early-exit vs constant-time comparison & RSA exponentiation timing)
- **Differential Cryptanalysis** (educational 4-bit S-box DDT & subkey recovery)

### 🕵️ Steganography
- **Image Steganography** (LSB method on RGB images)
- **Audio Steganography** (LSB method on 8-bit/16-bit PCM `.wav` files)
- **Text Steganography** (zero-width Unicode encoding)
- **File Format Steganography** (length-prefixed EOF trailer framing)

### 🛡️ Advanced Features
- **Hash Functions** (MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512)
- **Key Generation** utilities
- **Secure Key Storage** in memory
- **Quantum-resistant (Educational)** implementations: LWE lattice encryption, Lamport SHA-256 one-time signatures, `[7,4,3]` Hamming McEliece encryption, and Kyber-style LWE KEM
- **Timing Attack** measurement helper

---

## 🛠️ Requirements

- Python **3.8+**
- `pip` (Python package manager)

### 📦 Dependencies (`requirements.txt`)

```
pycryptodome
cryptography
requests
colorama
tqdm
Pillow
```

| Package | Purpose |
|---|---|
| `pycryptodome` | AES, RSA, PKCS1_OAEP ciphers |
| `cryptography` | Fernet, PBKDF2, ECC, ECDSA |
| `requests` | PyPI version checking at startup |
| `colorama` | Colored terminal output |
| `tqdm` | Progress bars |
| `Pillow` | Image steganography (`PIL`) |

> **Note:** `main.py` automatically checks, installs, and updates these dependencies on startup using `importlib.metadata` and `pip`.

---

## 💻 Installation

### ⚡ Quick Start (Auto-install)

Just run the script — it will automatically detect, install, and update all required packages:

```bash
python main.py
```

---

### 📋 Install via `requirements.txt` (Recommended)

```bash
# 1. Clone the repository
git clone https://github.com/Soumit-Santra/Cryptography-Tool
cd Cryptography-Tool

# 2. (Optional) Create a virtual environment
python -m venv venv

# Activate on Windows:
venv\Scripts\activate

# Activate on macOS/Linux:
source venv/bin/activate

# 3. Install all dependencies at once
pip install -r requirements.txt

# 4. Run the tool
python main.py
```

---

### 🔄 Update Dependencies

To update all packages to their latest versions:

```bash
pip install -r requirements.txt --upgrade
```

---

### 🪟 Windows

```bash
python main.py
```

Dependencies install automatically on first run.

### 🍎 macOS / 🐧 Linux

```bash
python3 main.py
```

If you encounter permission issues:
```bash
pip install -r requirements.txt --user
```

---

## 🚦 Usage

### Interactive Menu System

Run `main.py` and choose from 44 cryptographic operations (options `1`–`44`, `45` to exit):

```text
CLASSIC CIPHERS:
1.  Caesar Cipher (Enhanced)
2.  Vigenère Cipher
3.  Playfair Cipher
[...]

MODERN ENCRYPTION:
19. Fernet (Encrypt/Decrypt)
20. RSA (Encrypt/Decrypt)
[...]

ANALYSIS TOOLS:
12. Frequency Analysis
13. Language Detection
[...]
```

### Example Usage

**Encrypt with Caesar Cipher:**
```text
Enter your choice (1-45): 1
Encrypt or Decrypt? (e/d): e
Enter text: Hello World
Enter shift value: 3
 Encrypted: Khoor Zruog
```

**Frequency Analysis:**
```text
Enter your choice (1-45): 12
Enter text for frequency analysis: HELLO WORLD
[Displays frequency histogram]
```

**RSA Key Generation:**
```text
Enter your choice (1-45): 21
Enter key size (default 2048): 2048
[Generates and displays RSA key pair]
```

---

## 📊 Educational Examples

### Classical Cipher Breaking

Learn how classical ciphers can be broken:
- Use frequency analysis to identify substitution patterns
- Apply statistical methods to determine cipher types
- Understand the importance of key length in security

### Modern Cryptography

Explore secure implementations:
- Generate proper cryptographic keys
- Understand the difference between symmetric and asymmetric encryption
- Learn about digital signatures and authentication

### Cryptanalysis Techniques

**Educational cryptanalysis methods:**
- Kasiski examination for Vigenère ciphers
- Statistical analysis for cipher identification
- Entropy testing for randomness assessment

---

## 🎓 Learning Objectives

This tool helps users understand:

1. **Historical Cryptography** - Why classical ciphers are vulnerable
2. **Modern Security** - How current systems protect data
3. **Cryptanalysis** - Methods for analyzing unknown ciphers
4. **Implementation** - Proper use of cryptographic libraries
5. **Security Principles** - Best practices in cryptographic design

---

## ⚖️ Legal Considerations

### Allowed Uses
- ✅ Educational learning and coursework
- ✅ Authorized security research
- ✅ Academic research projects
- ✅ Personal skill development
- ✅ Penetration testing with written permission

### Prohibited Uses
- ❌ Unauthorized system access
- ❌ Breaking encryption without permission
- ❌ Illegal surveillance or espionage
- ❌ Academic dishonesty or cheating
- ❌ Any malicious or harmful activities

---

## 🔒 Security Notes

- **Keys are stored in memory only** during execution
- **No persistent key storage** by default
- **Educational implementations** may not be production-ready
- **Some algorithms are deprecated** (MD5, SHA-1, etc.) — included for learning only
- **Use production libraries** for real applications

---

## 🚨 Responsible Disclosure

If you discover vulnerabilities in the educational implementations:
1. Do not exploit them maliciously
2. Document the issue responsibly
3. Use findings for educational purposes only
4. Consider contributing improvements

---

## 🤝 Contributing

Contributions are welcome for:
- Educational improvements
- Additional cipher implementations
- Better documentation
- Security enhancements
- Bug fixes

Please ensure all contributions maintain the educational focus and ethical guidelines.

---

## 📚 Further Reading

**Recommended Resources:**
- *Applied Cryptography* by Bruce Schneier
- *Cryptography Engineering* by Ferguson, Schneier, and Kohno
- *The Code Book* by Simon Singh
- NIST Cryptographic Standards
- Academic cryptography courses

---

## ⚠️ Final Warning

**This tool contains powerful cryptanalysis capabilities. Use them responsibly:**

- Never attempt to break encryption without explicit authorization
- Respect privacy and legal boundaries
- Use knowledge gained for constructive purposes
- Remember that unauthorized access is illegal in most jurisdictions
- When in doubt, don't use the tool

**The power to understand cryptography comes with the responsibility to use that knowledge ethically.**

---

## 📄 License

This educational tool is provided for learning purposes. Users are responsible for ensuring their use complies with applicable laws and ethical standards.

---

*"Knowledge is power, but with power comes responsibility. Use cryptographic knowledge to protect, not to harm."*
