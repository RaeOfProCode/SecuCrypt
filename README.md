# SecuCrypt

An educational command-line cryptography tool built with Python to explore symmetric encryption, hashing, and text encoding.

## Preview

![SecuCrypt Terminal Interface](https://github.com/user-attachments/assets/b2d1b509-f7aa-4624-b6ed-eac8dc7dde02)

## Features

- AES encryption (CBC mode)
- DES encryption (CBC mode)
- MD5, SHA-1, and SHA-256 hashing
- Text and hexadecimal conversion utilities
- Interactive terminal interface with Rich
- Terminal-width-aware interface presentation

## Tech Stack

- Python
- PyCryptodome — cryptographic operations
- Rich — interactive terminal interface
- binascii — hexadecimal conversions

## Getting Started

### Prerequisites

- Python 3.12 or newer
- pip

### Installation

```bash
git clone https://github.com/RaeOfProCode/SecuCrypt.git
cd SecuCrypt

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
python secucrypt.py
```

## Security Limitations

SecuCrypt is an educational project and is not intended for production security applications or protecting sensitive information.

DES, MD5, and SHA-1 are included for historical and educational purposes. The current CBC encryption implementation does not provide authentication or preserve the initialization vector in its output.

## Potential Improvements

- Authenticated encryption using AES-GCM
- Encryption and decryption round-trip support
- Improved input validation and error handling
- Automated unit testing
- Separation of cryptographic logic from the terminal interface
