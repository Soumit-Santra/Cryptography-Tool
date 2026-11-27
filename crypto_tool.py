"""
Cryptography Tool
========================================================================

Copyright (c) 2026 [Soumit Santra]
All rights reserved.

===================================================================
Author: [Soumit Santra]
Created: 2025
Last Modified: 2026
"""
import sys
import subprocess
import importlib
import importlib.metadata

# Check, install, and update required packages
def check_and_install_packages():
    required_packages = {
        'pycryptodome': 'Crypto',  # For AES, RSA, etc.
        'cryptography': 'cryptography',  # For modern crypto functions.
        'requests': 'requests',  # For version checking.
        'colorama': 'colorama',  # For colored output.
        'tqdm': 'tqdm',  # For progress bars.
        'Pillow': 'PIL'  # For image steganography.
    }
    
    def install_package(package):
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", package])
            print(f"Successfully installed {package}")
        except subprocess.CalledProcessError:
            print(f"Failed to install {package}")
            return False
        return True

    def update_package(package):
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", package])
            print(f"Successfully updated {package}")
        except subprocess.CalledProcessError:
            print(f"Failed to update {package}")
            return False
        return True

    def get_latest_version(package):
        try:
            import requests
            response = requests.get(f"https://pypi.org/pypi/{package}/json", timeout=5)
            return response.json()['info']['version']
        except:
            return None

    def is_outdated(current, latest):
        try:
            from packaging.version import Version
            return Version(current) < Version(latest)
        except Exception:
            def _ver_tuple(v):
                return tuple(int(''.join(c for c in p if c.isdigit()) or 0) for p in v.split('.'))
            return _ver_tuple(current) < _ver_tuple(latest)

    print("Checking required packages...")
    for package, import_name in required_packages.items():
        try:
            importlib.import_module(import_name)
            current_version = importlib.metadata.version(package)
            latest_version = get_latest_version(package)
            
            if latest_version and is_outdated(current_version, latest_version):
                print(f"Updating {package} from {current_version} to {latest_version}")
                update_package(package)
            else:
                print(f"✓ {package} is up to date (version {current_version})")
                
        except ImportError:
            print(f"Installing missing package: {package}")
            install_package(package)

# Run package check at startup
check_and_install_packages()

# Now import the required packages
import string
import random
import base64
import hashlib
import os
import json
import struct
import time
import wave
from collections import Counter
import math
import binascii
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from cryptography.fernet import Fernet
from colorama import init, Fore, Style
from tqdm import tqdm
import secrets
import hmac as py_hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, utils, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature
from PIL import Image
import io

# Initialize colorama
init()

class IntermediateCryptoTool:
    def __init__(self):
        # Character sets for various ciphers
        self.alphabet = string.ascii_lowercase
        self.extended_alphabet = string.ascii_letters + string.digits + string.punctuation
        self.fernet_key = None
        self.rsa_key = None
        self.secure_storage = {}
        self.ecc_private_key = None
        self.ecc_public_key = None
        self.eddsa_private_key = None
        self.lwe_keys = None
        self.lwe_ciphertext = None
        self.lamport_keys = None
        self.lamport_signature = None
        self.mceliece_keys = None
        self.mceliece_ciphertext = None

    #  CLASSIC CIPHERS 
    # Caesar cipher encryption with extended character set
    def caesar_encrypt(self, text, shift):
        result = ""
        for char in text:
            if char in self.extended_alphabet:
                old_pos = self.extended_alphabet.index(char)
                new_pos = (old_pos + shift) % len(self.extended_alphabet)
                result += self.extended_alphabet[new_pos]
            else:
                result += char
        return result
    
    # Caesar cipher decryption (simply negative shift)
    def caesar_decrypt(self, text, shift):
        return self.caesar_encrypt(text, -shift)
    
    def _vigenere_transform(self, text, key, decrypt=False):
        clean_key = ''.join(c for c in key.upper() if c.isalpha())
        if not clean_key:
            raise ValueError("Key must contain at least one alphabetic character.")

        result = []
        key_index = 0
        sign = -1 if decrypt else 1

        for char in text:
            if char.isalpha():
                is_upper = char.isupper()
                key_char = clean_key[key_index % len(clean_key)]
                char_pos = ord(char.upper()) - ord('A')
                key_pos = ord(key_char) - ord('A')
                shifted = chr(((char_pos + sign * key_pos) % 26) + ord('A'))
                result.append(shifted if is_upper else shifted.lower())
                key_index += 1
            else:
                result.append(char)

        return ''.join(result)

    # Vigenère cipher encryption (classic polyalphabetic cipher)
    def vigenere_encrypt(self, text, key):
        return self._vigenere_transform(text, key, decrypt=False)
    
    # Vigenère cipher decryption
    def vigenere_decrypt(self, text, key):
        return self._vigenere_transform(text, key, decrypt=True)
    
    # Playfair cipher encryption (digraph substitution)
    def playfair_encrypt(self, text, key):
        matrix = self.create_playfair_matrix(key)
        text = self.prepare_playfair_text(text)
        
        result = ""
        for i in range(0, len(text), 2):
            if i + 1 < len(text):
                result += self.playfair_encrypt_pair(text[i], text[i+1], matrix)
            else:
                result += self.playfair_encrypt_pair(text[i], 'X', matrix)
        
        return result
    
    # Playfair cipher decryption
    def playfair_decrypt(self, text, key):
        matrix = self.create_playfair_matrix(key)
        clean_text = ''.join(c for c in text.upper().replace('J', 'I') if c.isalpha())
        if len(clean_text) % 2 == 1:
            clean_text += 'X'
        
        result = ""
        for i in range(0, len(clean_text), 2):
            result += self.playfair_decrypt_pair(clean_text[i], clean_text[i+1], matrix)
        
        return result
    
    # Create 5x5 Playfair matrix from key
    def create_playfair_matrix(self, key):
        key = key.upper().replace('J', 'I')
        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        
        seen = set()
        unique_key = ""
        for char in key:
            if char not in seen and char in alphabet:
                unique_key += char
                seen.add(char)
        
        for char in alphabet:
            if char not in seen:
                unique_key += char
        
        matrix = []
        for i in range(5):
            matrix.append(unique_key[i*5:(i+1)*5])
        
        return matrix
    
    # Prepare text for Playfair cipher (remove non-alpha, handle double letters)
    def prepare_playfair_text(self, text):
        text = text.upper().replace('J', 'I')
        text = ''.join(char for char in text if char.isalpha())
        
        prepared = ""
        i = 0
        while i < len(text):
            prepared += text[i]
            if i + 1 < len(text) and text[i] == text[i + 1]:
                prepared += 'X'
            i += 1
        
        if len(prepared) % 2 == 1:
            prepared += 'X'
        
        return prepared
    
    # Find row and column of character in Playfair matrix
    def find_position(self, char, matrix):
        for i, row in enumerate(matrix):
            if char in row:
                return i, row.index(char)
        return None, None
    
    # Encrypt a pair of characters using Playfair rules
    def playfair_encrypt_pair(self, char1, char2, matrix):
        row1, col1 = self.find_position(char1, matrix)
        row2, col2 = self.find_position(char2, matrix)
        
        if row1 == row2:
            return matrix[row1][(col1 + 1) % 5] + matrix[row2][(col2 + 1) % 5]
        elif col1 == col2:
            return matrix[(row1 + 1) % 5][col1] + matrix[(row2 + 1) % 5][col2]
        else:
            return matrix[row1][col2] + matrix[row2][col1]
    
    # Decrypt a pair of characters using Playfair rules
    def playfair_decrypt_pair(self, char1, char2, matrix):
        row1, col1 = self.find_position(char1, matrix)
        row2, col2 = self.find_position(char2, matrix)
        
        if row1 == row2:
            return matrix[row1][(col1 - 1) % 5] + matrix[row2][(col2 - 1) % 5]
        elif col1 == col2:
            return matrix[(row1 - 1) % 5][col1] + matrix[(row2 - 1) % 5][col2]
        else:
            return matrix[row1][col2] + matrix[row2][col1]
    
    # Rail Fence cipher encryption (zigzag transposition)
    def rail_fence_encrypt(self, text, rails):
        if rails < 1:
            raise ValueError("Number of rails must be at least 1.")
        if rails == 1 or len(text) <= 1:
            return text
        
        fence = [['' for _ in range(len(text))] for _ in range(rails)]
        rail = 0
        direction = 1
        
        for i, char in enumerate(text):
            fence[rail][i] = char
            rail += direction
            
            if rail == rails - 1 or rail == 0:
                direction *= -1
        
        result = ""
        for row in fence:
            result += ''.join(row)
        
        return result
    
    # Rail Fence cipher decryption
    def rail_fence_decrypt(self, text, rails):
        if rails < 1:
            raise ValueError("Number of rails must be at least 1.")
        if rails == 1 or len(text) <= 1:
            return text
        
        fence = [['' for _ in range(len(text))] for _ in range(rails)]
        rail = 0
        direction = 1
        
        for i in range(len(text)):
            fence[rail][i] = '*'
            rail += direction
            
            if rail == rails - 1 or rail == 0:
                direction *= -1
        
        index = 0
        for i in range(rails):
            for j in range(len(text)):
                if fence[i][j] == '*':
                    fence[i][j] = text[index]
                    index += 1
        
        result = ""
        rail = 0
        direction = 1
        
        for i in range(len(text)):
            result += fence[rail][i]
            rail += direction
            
            if rail == rails - 1 or rail == 0:
                direction *= -1
        
        return result
    
    # Atbash cipher (alphabet reversal)
    def atbash_encrypt(self, text):
        result = ""
        for char in text:
            if char.isalpha():
                if char.isupper():
                    result += chr(ord('Z') - (ord(char) - ord('A')))
                else:
                    result += chr(ord('z') - (ord(char) - ord('a')))
            else:
                result += char
        return result
    
    # Atbash cipher decryption (same as encryption)
    def atbash_decrypt(self, text):
        return self.atbash_encrypt(text)
    
    # ROT13 cipher encryption/decryption (simple letter rotation)
    def rot13_encrypt(self, text):
        result = ""
        for char in text:
            if char.isalpha():
                if char.isupper():
                    result += chr((ord(char) - ord('A') + 13) % 26 + ord('A'))
                else:
                    result += chr((ord(char) - ord('a') + 13) % 26 + ord('a'))
            else:
                result += char
        return result
    
    # ROT13 cipher decryption (same as encryption)
    def rot13_decrypt(self, text):
        return self.rot13_encrypt(text)
    
    #  ENCODING/DECODING 

    # Base64 encoding (text to base64 string)
    def base64_encode(self, text):
        return base64.b64encode(text.encode()).decode()
    
    # Base64 decoding (base64 string to text)
    def base64_decode(self, text):
        try:
            return base64.b64decode(text).decode()
        except Exception as e:
            return f"Error decoding: {e}"
    
    # Hexadecimal encoding (text to hex string)
    def hex_encode(self, text):
        return text.encode().hex()
    
    # Hexadecimal decoding (hex string to text)
    def hex_decode(self, text):
        try:
            return bytes.fromhex(text).decode()
        except Exception as e:
            return f"Error decoding: {e}"
    
    # Binary encoding (text to binary string)
    def binary_encode(self, text):
        return ' '.join(format(ord(char), '08b') for char in text)
    
    # Binary decoding (binary string to text)
    def binary_decode(self, text):
        try:
            binary_values = text.split()
            return ''.join(chr(int(binary, 2)) for binary in binary_values)
        except Exception as e:
            return f"Error decoding: {e}"
    
    # Morse code encoding (text to Morse)
    def morse_encode(self, text):
        morse_dict = {
            'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.',
            'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..',
            'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.',
            'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
            'Y': '-.--', 'Z': '--..', '0': '-----', '1': '.----', '2': '..---',
            '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...',
            '8': '---..', '9': '----.', ' ': '/', '.': '.-.-.-', ',': '--..--', '?': '..--..',
            '!': '-.-.--', ':': '---...', ';': '-.-.-.', "'": '.----.', '-': '-....-',
            '_': '..--.-', '"': '.-..-.', '(': '-.--.', ')': '-.--.-', '&': '.-...',
            '@': '.--.-.', '=': '-...-', '+': '.-.-.', '$': '...-..-'
        }
        
        result = []
        for char in text.upper():
            if char in morse_dict:
                result.append(morse_dict[char])
            else:
                result.append(char)
        
        return ' '.join(result)
    
    # Morse code decoding (Morse to text)
    def morse_decode(self, text):
        morse_dict = {
            '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
            '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
            '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
            '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
            '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
            '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7',
            '---..': '8', '----.': '9', '/': ' ', '.-.-.-': '.', '--..--': ',', '..--..': '?',
            '-.-.--': '!', '---...': ':', '-.-.-.': ';', '.----.': "'", '-....-': '-',
            '..--.-': '_', '.-..-.': '"', '-.--.': '(', '-.--.-': ')', '.-...': '&',
            '.--.-.': '@', '-...-': '=', '.-.-.': '+', '...-..-': '$'
        }
        
        result = []
        for code in text.split():
            if code in morse_dict:
                result.append(morse_dict[code])
            else:
                result.append(code)
        
        return ''.join(result)
    
    #  HASH FUNCTIONS 

    # Hash text using specified algorithm (MD5, SHA1, SHA256, etc.)
    def hash_text(self, text, algorithm='sha256'):
        algorithms = {
            'md5': hashlib.md5,
            'sha1': hashlib.sha1,
            'sha224': hashlib.sha224,
            'sha256': hashlib.sha256,
            'sha384': hashlib.sha384,
            'sha512': hashlib.sha512
        }
        
        if algorithm not in algorithms:
            return "Unsupported algorithm"
        
        return algorithms[algorithm](text.encode()).hexdigest()
    
    #  ANALYSIS TOOLS 

    # Frequency analysis: count letter frequencies and show histogram
    def frequency_analysis(self, text):
        text = ''.join(char.upper() for char in text if char.isalpha())
        
        if not text:
            return "No alphabetic characters found"
        
        counter = Counter(text)
        total = len(text)
        
        print("Frequency Analysis:")
        print("-" * 35)
        print("Letter | Count | Frequency | Graph")
        print("-" * 35)
        
        for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
            count = counter.get(letter, 0)
            frequency = (count / total) * 100 if total > 0 else 0
            bar = '█' * int(frequency / 2)
            print(f"   {letter}   |  {count:3d}  |   {frequency:5.1f}%  | {bar}")
        
        return counter
    
    # Simple language detection based on English letter frequency
    def detect_language(self, text):
        english_freq = {
            'E': 12.7, 'T': 9.1, 'A': 8.2, 'O': 7.5, 'I': 7.0, 'N': 6.7,
            'S': 6.3, 'H': 6.1, 'R': 6.0, 'D': 4.3, 'L': 4.0, 'C': 2.8,
            'U': 2.8, 'M': 2.4, 'W': 2.4, 'F': 2.2, 'G': 2.0, 'Y': 2.0,
            'P': 1.9, 'B': 1.3, 'V': 1.0, 'K': 0.8, 'J': 0.15, 'X': 0.15,
            'Q': 0.10, 'Z': 0.07
        }
        
        text = ''.join(char.upper() for char in text if char.isalpha())
        if not text:
            return "No alphabetic characters found"
        
        counter = Counter(text)
        total = len(text)
        
        chi_squared = 0
        for letter in string.ascii_uppercase:
            observed = counter.get(letter, 0)
            expected = (english_freq.get(letter, 0) / 100) * total
            if expected > 0:
                chi_squared += ((observed - expected) ** 2) / expected
        
        if chi_squared < 50:
            return "Likely English text"
        elif chi_squared < 100:
            return "Possibly English text"
        else:
            return "Unlikely to be English text"
    
    #  BRUTE FORCE TOOLS 
    # Brute force Caesar cipher and analyze each shift for English likelihood
    def brute_force_caesar(self, text):
        print("Caesar Cipher Brute Force Analysis:")
        print("-" * 60)
        
        best_candidates = []
        
        for shift in range(26):
            decrypted = self.caesar_decrypt(text, shift)
            language_score = self.detect_language(decrypted)
            
            print(f"Shift {shift:2d}: {decrypted[:50]}...")
            print(f"         Language: {language_score}")
            print()
            
            if "Likely English" in language_score or "Possibly English" in language_score:
                best_candidates.append((shift, decrypted, language_score))
        
        if best_candidates:
            print("\nBest Candidates:")
            print("-" * 40)
            for shift, text, score in best_candidates:
                print(f"Shift {shift:2d} ({score}): {text}")
        else:
            print("No likely English text found in any shift.")
        
        return best_candidates
    
    # Estimate Vigenère key length using Index of Coincidence
    def brute_force_vigenere_key_length(self, text, max_key_length=20):
        text = ''.join(char.upper() for char in text if char.isalpha())
        
        print("Vigenère Key Length Analysis (Index of Coincidence):")
        print("-" * 55)
        print("Key Length | Index of Coincidence | Likelihood")
        print("-" * 55)
        
        likely_lengths = []
        
        for key_length in range(1, min(max_key_length + 1, len(text) // 2)):
            ic_sum = 0
            
            for i in range(key_length):
                subsequence = text[i::key_length]
                if len(subsequence) > 1:
                    counter = Counter(subsequence)
                    n = len(subsequence)
                    ic = sum(count * (count - 1) for count in counter.values()) / (n * (n - 1))
                    ic_sum += ic
            
            avg_ic = ic_sum / key_length if key_length > 0 else 0
            
            likelihood = "High" if avg_ic > 0.06 else "Medium" if avg_ic > 0.045 else "Low"
            if avg_ic > 0.06:
                likely_lengths.append(key_length)
            
            print(f"    {key_length:2d}     |       {avg_ic:.4f}       |    {likelihood}")
        
        if likely_lengths:
            print(f"\nMost likely key lengths: {likely_lengths}")
        else:
            print("\nNo highly likely key lengths found.")
        
        return likely_lengths
    
    #  MODERN ENCRYPTION 
    # Generate a new Fernet key for symmetric encryption
    def generate_fernet_key(self):
        self.fernet_key = Fernet.generate_key()
        return self.fernet_key

    # Encrypt text using Fernet (symmetric encryption)
    def fernet_encrypt(self, text):
        if not self.fernet_key:
            self.generate_fernet_key()
        f = Fernet(self.fernet_key)
        return f.encrypt(text.encode()).decode()

    # Decrypt text using Fernet (symmetric encryption)
    def fernet_decrypt(self, text):
        if not self.fernet_key:
            raise ValueError("No Fernet key available. Generate or load a key first.")
        f = Fernet(self.fernet_key)
        return f.decrypt(text.encode()).decode()

    # Generate RSA key pair (asymmetric encryption)
    def generate_rsa_keypair(self, size=2048):
        self.rsa_key = RSA.generate(size)
        return {
            'private': self.rsa_key.export_key().decode(),
            'public': self.rsa_key.publickey().export_key().decode()
        }

    # Encrypt text using RSA (asymmetric encryption)
    def rsa_encrypt(self, text, public_key=None):
        if not public_key and not self.rsa_key:
            raise ValueError("No RSA key available")
        key = RSA.import_key(public_key) if public_key else self.rsa_key.publickey()
        cipher = PKCS1_OAEP.new(key)
        return cipher.encrypt(text.encode('utf-8')).hex()

    # Decrypt text using RSA (asymmetric encryption)
    def rsa_decrypt(self, text, private_key=None):
        if not private_key and not self.rsa_key:
            raise ValueError("No RSA private key available")
        key = RSA.import_key(private_key) if private_key else self.rsa_key
        cipher = PKCS1_OAEP.new(key)
        return cipher.decrypt(bytes.fromhex(text)).decode('utf-8')

    #  ADVANCED CRYPTANALYSIS 
    # Kasiski examination for Vigenère cipher breaking (find repeated sequences and spacings)
    def kasiski_examination(self, ciphertext):
        ciphertext = ''.join([c for c in ciphertext.upper() if c.isalpha()])
        seq_spacings = {}
        for seq_len in range(3, 6):
            for i in range(len(ciphertext) - seq_len):
                seq = ciphertext[i:i+seq_len]
                for j in range(i+seq_len, len(ciphertext) - seq_len):
                    if ciphertext[j:j+seq_len] == seq:
                        if seq not in seq_spacings:
                            seq_spacings[seq] = []
                        seq_spacings[seq].append(j - i)
        factors = Counter()
        for spacings in seq_spacings.values():
            for space in spacings:
                for f in range(2, 21):
                    if space % f == 0:
                        factors[f] += 1
        print("Kasiski Examination Results:")
        print("Likely key lengths (factor counts):")
        for k, v in factors.most_common(10):
            print(f"  {k}: {v} times")
        return dict(factors)

    # Chi-squared analysis for monoalphabetic substitution cipher
    def chi_squared_substitution(self, ciphertext):
        english_freq = [
            8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153,
            0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056,
            2.758, 0.978, 2.360, 0.150, 1.974, 0.074
        ]
        text = ''.join([c.upper() for c in ciphertext if c.isalpha()])
        if not text:
            print("No alphabetic characters found.")
            return None
        observed = [text.count(chr(i+65)) for i in range(26)]
        total = sum(observed)
        chi2 = 0
        for i in range(26):
            expected = english_freq[i] * total / 100
            if expected > 0:
                chi2 += (observed[i] - expected) ** 2 / expected
        print(f"Chi-squared statistic: {chi2:.2f}")
        if chi2 < 150:
            print("Likely monoalphabetic substitution or English text.")
        else:
            print("Unlikely to be simple substitution/English.")
        return chi2

    # Linear cryptanalysis scaffold (block ciphers)
    def linear_cryptanalysis(self, ciphertext):
        print("Linear cryptanalysis not yet implemented (scaffold).")
        return None

    # Algebraic attack scaffold (block ciphers)
    def algebraic_attack(self, ciphertext):
        print("Algebraic attack not yet implemented (scaffold).")
        return None

    # Statistical tests for cipher identification (chi-squared and entropy)
    def statistical_cipher_id(self, ciphertext):
        # Use chi-squared and entropy as a simple test
        chi2 = self.chi_squared_substitution(ciphertext)
        ent = self.entropy_analysis(ciphertext)
        if chi2 is None or ent is None:
            print("Statistical ID: insufficient alphabetic or byte data for full classification.")
            return {"chi2": chi2, "entropy": ent}
        print(f"Statistical ID: Chi2={chi2:.2f}, Entropy={ent:.2f}")
        if chi2 < 150 and ent < 4.5:
            print("Likely classical cipher or English text.")
        elif ent > 4.5:
            print("Likely modern cipher or compressed data.")
        return {"chi2": chi2, "entropy": ent}

    #  DIGITAL SIGNATURES 

    # Digital signature generation/verification (RSA/ECDSA/EdDSA)
    def digital_signature(self, message, algo='rsa'):
        payload = message.encode('utf-8')
        if algo == 'rsa':
            if not self.rsa_key:
                self.generate_rsa_keypair()
            digest = SHA256.new(payload)
            signature = pkcs1_15.new(self.rsa_key).sign(digest)
            print(f"RSA signature (hex): {signature.hex()}")
            try:
                pkcs1_15.new(self.rsa_key.publickey()).verify(digest, signature)
                print("Signature verified: True")
            except (ValueError, TypeError) as e:
                print("Signature verified: False", e)
            return signature
        elif algo == 'ecdsa':
            if not self.ecc_private_key:
                self.elliptic_curve_crypto('keygen')
            signature = self.ecc_private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
            print(f"ECDSA signature: {binascii.hexlify(signature).decode()}")
            try:
                self.ecc_public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
                print("Signature verified: True")
            except InvalidSignature:
                print("Signature verified: False")
            return signature
        elif algo == 'eddsa':
            if not self.eddsa_private_key:
                self.eddsa_private_key = ed25519.Ed25519PrivateKey.generate()
            signature = self.eddsa_private_key.sign(payload)
            print(f"EdDSA (Ed25519) signature (hex): {signature.hex()}")
            try:
                self.eddsa_private_key.public_key().verify(signature, payload)
                print("Signature verified: True")
            except InvalidSignature:
                print("Signature verified: False")
            return signature
        else:
            print(f"Digital signature ({algo}) not supported.")
            return None

    #  HMAC (MAC) 
    # Message Authentication Code (HMAC) using SHA256/SHA512
    def hmac_mac(self, message, key, algo='sha256'):
        if algo not in ['sha256', 'sha512']:
            print("Unsupported HMAC algorithm.")
            return None
        digestmod = hashlib.sha256 if algo == 'sha256' else hashlib.sha512
        mac = py_hmac.new(key.encode(), message.encode(), digestmod).hexdigest()
        print(f"HMAC-{algo}: {mac}")
        return mac

    #  PASSWORD-BASED ENCRYPTION 
    # Password-based encryption using PBKDF2, Scrypt, or Argon2id
    def password_based_encryption(self, password, data, algo='pbkdf2'):
        salt = secrets.token_bytes(16)
        if algo == 'pbkdf2':
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100_000,
                backend=default_backend()
            )
        elif algo == 'scrypt':
            kdf = Scrypt(
                salt=salt,
                length=32,
                n=2**14,
                r=8,
                p=1,
            )
        elif algo == 'argon2':
            try:
                from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
            except ImportError:
                print("Argon2 requires cryptography >= 43.0.0.")
                return None
            kdf = Argon2id(
                salt=salt,
                length=32,
                iterations=2,
                lanes=4,
                memory_cost=65536,
            )
        else:
            print(f"Password-based encryption ({algo}) not implemented.")
            return None

        key = kdf.derive(password.encode('utf-8'))
        encrypted = Fernet(base64.urlsafe_b64encode(key)).encrypt(data.encode('utf-8'))
        print(f"Salt (hex): {salt.hex()}")
        print(f"Encrypted ({algo}): {encrypted.decode()}")
        return {"algo": algo, "salt": salt.hex(), "encrypted": encrypted.decode()}

    #  ECC (Elliptic Curve Cryptography) 
    # ECC key generation, sign, and verify using cryptography library
    def elliptic_curve_crypto(self, operation='keygen', curve='secp256k1'):
        supported_curves = {
            '': ec.SECP256K1,
            'secp256k1': ec.SECP256K1,
            'secp256r1': ec.SECP256R1,
            'p256': ec.SECP256R1,
            'secp384r1': ec.SECP384R1,
            'p384': ec.SECP384R1,
            'secp521r1': ec.SECP521R1,
            'p521': ec.SECP521R1,
        }
        if operation == 'keygen':
            curve_cls = supported_curves.get((curve or '').lower())
            if not curve_cls:
                print(f"Unsupported ECC curve ({curve}). Supported: secp256k1, secp256r1, secp384r1, secp521r1.")
                return None
            self.ecc_private_key = ec.generate_private_key(curve_cls(), default_backend())
            self.ecc_public_key = self.ecc_private_key.public_key()
            priv_bytes = self.ecc_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
            pub_bytes = self.ecc_public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)
            print("ECC Private Key:\n", priv_bytes.decode())
            print("ECC Public Key:\n", pub_bytes.decode())
            return {"private": priv_bytes.decode(), "public": pub_bytes.decode()}
        elif operation == 'sign':
            if not self.ecc_private_key:
                print("No ECC private key. Generate first.")
                return None
            msg = input("Enter message to sign: ")
            signature = self.ecc_private_key.sign(msg.encode(), ec.ECDSA(hashes.SHA256()))
            print("Signature (hex):", binascii.hexlify(signature).decode())
            return signature
        elif operation == 'verify':
            if not self.ecc_public_key:
                print("No ECC public key. Generate first.")
                return None
            msg = input("Enter message to verify: ")
            sig_hex = input("Enter signature (hex): ").strip()
            try:
                signature = binascii.unhexlify(sig_hex)
                self.ecc_public_key.verify(signature, msg.encode(), ec.ECDSA(hashes.SHA256()))
                print("Signature verified: True")
            except (binascii.Error, ValueError) as e:
                print(f"Invalid signature hex format: {e}")
            except InvalidSignature:
                print("Signature verified: False")
        else:
            print(f"ECC operation ({operation}) not implemented.")
            return None

    #  STEGANOGRAPHY 
    def _encode_bits_utf8(self, message):
        return ''.join(format(b, '08b') for b in (message.encode('utf-8') + b'\x00'))

    def _decode_bits_utf8(self, bits):
        raw = bytearray()
        for i in range(0, len(bits), 8):
            byte = bits[i:i+8]
            if len(byte) < 8:
                break
            val = int(byte, 2)
            if val == 0:
                break
            raw.append(val)
        return raw.decode('utf-8', errors='replace')

    # Image steganography using LSB (hide/extract message in image)
    def image_steganography(self, image_path, message='', mode='hide'):
        if mode == 'hide':
            img = Image.open(image_path).convert('RGB')
            bits = self._encode_bits_utf8(message)
            pixels = list(img.getdata())
            if len(bits) > len(pixels) * 3:
                raise ValueError("Message too large for this image.")
            new_pixels = []
            bit_idx = 0
            for r, g, b in pixels:
                if bit_idx < len(bits):
                    r = (r & ~1) | int(bits[bit_idx])
                    bit_idx += 1
                if bit_idx < len(bits):
                    g = (g & ~1) | int(bits[bit_idx])
                    bit_idx += 1
                if bit_idx < len(bits):
                    b = (b & ~1) | int(bits[bit_idx])
                    bit_idx += 1
                new_pixels.append((r, g, b))
            img.putdata(new_pixels)
            out_path = image_path + ".steg.png"
            img.save(out_path)
            print(f"Message hidden in {out_path}")
            return out_path
        elif mode == 'extract':
            img = Image.open(image_path).convert('RGB')
            bits = ''.join(str(color & 1) for pixel in img.getdata() for color in pixel)
            msg = self._decode_bits_utf8(bits)
            print(f"Extracted message: {msg}")
            return msg
        else:
            print(f"Image steganography ({mode}) not supported.")
            return None

    # Audio steganography using LSB on uncompressed PCM WAV files
    def audio_steganography(self, audio_path, message='', mode='hide'):
        if mode == 'hide':
            with wave.open(audio_path, 'rb') as wav_in:
                params = wav_in.getparams()
                if params.sampwidth not in (1, 2):
                    raise ValueError("Only 8-bit and 16-bit uncompressed PCM WAV files are supported.")
                frames = bytearray(wav_in.readframes(params.nframes))
            bits = self._encode_bits_utf8(message)
            step = params.sampwidth
            if len(bits) > len(frames) // step:
                raise ValueError("Message too large for this WAV file.")
            for i, bit in enumerate(bits):
                pos = i * step
                frames[pos] = (frames[pos] & ~1) | int(bit)
            out_path = audio_path + ".steg.wav"
            with wave.open(out_path, 'wb') as wav_out:
                wav_out.setparams(params)
                wav_out.writeframes(bytes(frames))
            print(f"Message hidden in {out_path}")
            return out_path
        elif mode == 'extract':
            with wave.open(audio_path, 'rb') as wav_in:
                params = wav_in.getparams()
                if params.sampwidth not in (1, 2):
                    raise ValueError("Only 8-bit and 16-bit uncompressed PCM WAV files are supported.")
                frames = wav_in.readframes(params.nframes)
            step = params.sampwidth
            bits = ''.join(str(frames[i] & 1) for i in range(0, len(frames), step))
            msg = self._decode_bits_utf8(bits)
            print(f"Extracted message: {msg}")
            return msg
        else:
            print(f"Audio steganography ({mode}) not supported.")
            return None

    # Text steganography using zero-width Unicode characters (hide/extract message in text)
    def text_steganography(self, text, message='', mode='hide'):
        zw_zero, zw_one = '\u200b', '\u200c'
        if mode == 'hide':
            bits = self._encode_bits_utf8(message)
            encoded_chars = [zw_zero if bit == '0' else zw_one for bit in bits]
            stego = []
            idx = 0
            for char in text:
                stego.append(char)
                if idx < len(encoded_chars):
                    stego.append(encoded_chars[idx])
                    idx += 1
            if idx < len(encoded_chars):
                stego.extend(encoded_chars[idx:])
            result = ''.join(stego)
            print(f"Stego text:\n{result}")
            return result
        elif mode == 'extract':
            bits = ''.join('0' if ch == zw_zero else '1' for ch in text if ch in (zw_zero, zw_one))
            msg = self._decode_bits_utf8(bits)
            print(f"Extracted message: {msg}")
            return msg
        else:
            print(f"Text steganography ({mode}) not supported.")
            return None

    # File format steganography using length-prefixed EOF trailer framing
    def file_format_steganography(self, file_path, message='', mode='hide'):
        start_magic = b'\x89ADVSTEG\x00'
        end_magic = b'\x89ENDSTEG'
        if mode == 'hide':
            with open(file_path, 'rb') as f:
                raw = f.read()
            payload = message.encode('utf-8')
            trailer = start_magic + struct.pack('>I', len(payload)) + payload + end_magic
            root, ext = os.path.splitext(file_path)
            out_path = f"{root}.steg{ext}"
            with open(out_path, 'wb') as f:
                f.write(raw + trailer)
            print(f"Message hidden in {out_path}")
            return out_path
        elif mode == 'extract':
            with open(file_path, 'rb') as f:
                raw = f.read()
            idx = raw.rfind(start_magic)
            if idx == -1 or len(raw) < idx + len(start_magic) + 4 + len(end_magic):
                print("No hidden steganography payload found.")
                return None
            length_start = idx + len(start_magic)
            payload_len = struct.unpack('>I', raw[length_start:length_start + 4])[0]
            payload_start = length_start + 4
            payload_end = payload_start + payload_len
            if raw[payload_end:payload_end + len(end_magic)] != end_magic:
                print("Corrupted or invalid steganography trailer.")
                return None
            msg = raw[payload_start:payload_end].decode('utf-8', errors='replace')
            print(f"Extracted message: {msg}")
            return msg
        else:
            print(f"File format steganography ({mode}) not supported.")
            return None

    #  ADVANCED ANALYSIS TOOLS 
    # Entropy analysis for randomness testing (Shannon entropy)
    def entropy_analysis(self, data):
        if not data:
            print("No data provided.")
            return None
        if isinstance(data, str):
            data = data.encode()
        freq = Counter(data)
        total = len(data)
        entropy = -sum((count/total) * math.log2(count/total) for count in freq.values())
        print(f"Entropy: {entropy:.2f} bits/byte")
        return entropy

    # N-gram analysis for language detection/statistics
    def ngram_analysis(self, text, n=2):
        text = ''.join([c.lower() for c in text if c.isalpha()])
        ngrams = Counter([text[i:i+n] for i in range(len(text)-n+1)])
        print(f"Top {n}-grams:")
        for ng, count in ngrams.most_common(10):
            print(f"{ng}: {count}")
        return ngrams

    # Markov chain analysis for pattern recognition
    def markov_chain_analysis(self, text):
        text = ''.join([c.lower() for c in text if c.isalpha()])
        transitions = {}
        for i in range(len(text)-1):
            pair = (text[i], text[i+1])
            transitions[pair] = transitions.get(pair, 0) + 1
        print("Top transitions:")
        for k, v in sorted(transitions.items(), key=lambda x: -x[1])[:10]:
            print(f"{k}: {v}")
        return transitions

    # Visualization tools for frequency analysis (ASCII bar chart)
    def frequency_visualization(self, text):
        counter = Counter([c.upper() for c in text if c.isalpha()])
        total = sum(counter.values())
        for letter in string.ascii_uppercase:
            freq = counter.get(letter, 0)
            bar = '█' * int((freq/total)*40) if total else ''
            print(f"{letter}: {bar} ({freq})")
        return counter

    #  QUANTUM-RESISTANT CRYPTOGRAPHY 

    def _lwe_keygen(self, q=3329, n=8, m=16):
        mat_a = [[secrets.randbelow(q) for _ in range(n)] for _ in range(m)]
        secret_s = [secrets.choice((-1, 0, 1)) for _ in range(n)]
        error_e = [secrets.choice((-1, 0, 1)) for _ in range(m)]
        vec_b = [(sum(mat_a[i][j] * secret_s[j] for j in range(n)) + error_e[i]) % q for i in range(m)]
        return {"q": q, "n": n, "m": m, "A": mat_a, "b": vec_b, "s": secret_s}

    def _lwe_encrypt_bits(self, bits, pub_a, pub_b, q=3329):
        m = len(pub_a)
        n = len(pub_a[0])
        ct_pairs = []
        for bit in bits:
            r = [secrets.randbelow(2) for _ in range(m)]
            u = [sum(r[i] * pub_a[i][j] for i in range(m)) % q for j in range(n)]
            v = (sum(r[i] * pub_b[i] for i in range(m)) + (1 if bit == '1' else 0) * (q // 2)) % q
            ct_pairs.append([u, v])
        return ct_pairs

    def _lwe_decrypt_bits(self, ct_pairs, secret_s, q=3329):
        n = len(secret_s)
        low, high = q // 4, (3 * q) // 4
        bits = []
        for u, v in ct_pairs:
            d = (v - sum(u[j] * secret_s[j] for j in range(n))) % q
            bits.append('1' if low <= d < high else '0')
        return ''.join(bits)

    # Lattice-based cryptography (educational LWE cryptosystem)
    def lattice_based_crypto(self, operation='keygen', data=None):
        if operation == 'keygen':
            self.lwe_keys = self._lwe_keygen()
            print(f"LWE keypair generated (q={self.lwe_keys['q']}, n={self.lwe_keys['n']}, m={self.lwe_keys['m']}).")
            print(f"Public vector b: {self.lwe_keys['b']}")
            return self.lwe_keys
        elif operation == 'encrypt':
            if not self.lwe_keys:
                self.lattice_based_crypto('keygen')
            plaintext = data if data is not None else "Hello PQ"
            bits = self._encode_bits_utf8(plaintext)
            ct = self._lwe_encrypt_bits(bits, self.lwe_keys["A"], self.lwe_keys["b"], self.lwe_keys["q"])
            self.lwe_ciphertext = json.dumps({"ct": ct})
            print(f"LWE encrypted {len(bits)} bits ({len(plaintext.encode('utf-8'))} bytes).")
            return self.lwe_ciphertext
        elif operation == 'decrypt':
            if not self.lwe_keys:
                print("No LWE keypair available. Run keygen first.")
                return None
            payload = data if data is not None else self.lwe_ciphertext
            if not payload:
                print("No LWE ciphertext available to decrypt.")
                return None
            parsed = json.loads(payload) if isinstance(payload, str) else payload
            bits = self._lwe_decrypt_bits(parsed["ct"], self.lwe_keys["s"], self.lwe_keys["q"])
            plaintext = self._decode_bits_utf8(bits)
            print(f"LWE decrypted: {plaintext}")
            return plaintext
        else:
            print(f"Lattice-based crypto ({operation}) not supported.")
            return None

    # Hash-based signature (Lamport One-Time Signature using SHA-256)
    def hash_based_signature(self, operation='sign', message=None, signature=None):
        def _sha256_bits(msg_bytes):
            return ''.join(format(b, '08b') for b in hashlib.sha256(msg_bytes).digest())

        if operation == 'sign':
            if not self.lamport_keys or self.lamport_keys["used"]:
                sk = [(secrets.token_bytes(32), secrets.token_bytes(32)) for _ in range(256)]
                pk = [(hashlib.sha256(a).digest(), hashlib.sha256(b).digest()) for a, b in sk]
                self.lamport_keys = {"sk": sk, "pk": pk, "used": False}
            msg = message if message is not None else "Hello Lamport"
            bits = _sha256_bits(msg.encode('utf-8'))
            sig = [self.lamport_keys["sk"][i][int(bit)].hex() for i, bit in enumerate(bits)]
            self.lamport_keys["used"] = True
            self.lamport_signature = {"message": msg, "sig": sig}
            print(f"Lamport OTS generated (256 x 32-byte blocks). First block: {sig[0][:24]}...")
            return self.lamport_signature
        elif operation == 'verify':
            if not self.lamport_keys:
                print("No Lamport public key available. Sign a message first.")
                return False
            target_msg = message if message is not None else (self.lamport_signature["message"] if self.lamport_signature else None)
            sig_list = signature if signature is not None else (self.lamport_signature["sig"] if self.lamport_signature else None)
            if target_msg is None or not sig_list or len(sig_list) != 256:
                print("Lamport signature verified: False (missing or malformed signature)")
                return False
            bits = _sha256_bits(target_msg.encode('utf-8'))
            pk = self.lamport_keys["pk"]
            try:
                valid = all(
                    hashlib.sha256(bytes.fromhex(sig_list[i])).digest() == pk[i][int(bit)]
                    for i, bit in enumerate(bits)
                )
            except ValueError:
                valid = False
            print(f"Lamport signature verified: {valid}")
            return valid
        else:
            print(f"Hash-based signature ({operation}) not supported.")
            return None

    # Code-based cryptography (educational McEliece using [7,4,3] Hamming code)
    def code_based_crypto(self, operation='keygen', data=None):
        g_mat = [
            [1, 0, 0, 0, 1, 1, 0],
            [0, 1, 0, 0, 1, 0, 1],
            [0, 0, 1, 0, 0, 1, 1],
            [0, 0, 0, 1, 1, 1, 1],
        ]
        h_mat = [
            [1, 1, 0, 1, 1, 0, 0],
            [1, 0, 1, 1, 0, 1, 0],
            [0, 1, 1, 1, 0, 0, 1],
        ]
        if operation == 'keygen':
            s_mat = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
            s_inv = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
            for _ in range(12):
                i, j = secrets.randbelow(4), secrets.randbelow(4)
                if i != j:
                    s_mat[i] = [s_mat[i][c] ^ s_mat[j][c] for c in range(4)]
                    for r in range(4):
                        s_inv[r][j] ^= s_inv[r][i]
            perm = list(range(7))
            for i in range(6, 0, -1):
                j = secrets.randbelow(i + 1)
                perm[i], perm[j] = perm[j], perm[i]
            inv_perm = [0] * 7
            for idx, p_idx in enumerate(perm):
                inv_perm[p_idx] = idx
            s_g = [[sum(s_mat[r][k] * g_mat[k][c] for k in range(4)) % 2 for c in range(7)] for r in range(4)]
            g_pub = [[row[perm[c]] for c in range(7)] for row in s_g]
            self.mceliece_keys = {"g_pub": g_pub, "s_inv": s_inv, "inv_perm": inv_perm, "h_mat": h_mat}
            print("McEliece [7,4,3] Hamming keypair generated.")
            return self.mceliece_keys
        elif operation == 'encrypt':
            if not self.mceliece_keys:
                self.code_based_crypto('keygen')
            plaintext = data if data is not None else "Hello McEliece"
            g_pub = self.mceliece_keys["g_pub"]
            blocks = []
            for byte in plaintext.encode('utf-8'):
                for nibble in ((byte >> 4) & 0xF, byte & 0xF):
                    m_vec = [(nibble >> (3 - bit)) & 1 for bit in range(4)]
                    codeword = [sum(m_vec[r] * g_pub[r][c] for r in range(4)) % 2 for c in range(7)]
                    err_pos = secrets.randbelow(7)
                    codeword[err_pos] ^= 1
                    blocks.append(codeword)
            self.mceliece_ciphertext = json.dumps({"blocks": blocks})
            print(f"McEliece encrypted {len(blocks)} code blocks.")
            return self.mceliece_ciphertext
        elif operation == 'decrypt':
            if not self.mceliece_keys:
                print("No McEliece keypair available. Run keygen first.")
                return None
            payload = data if data is not None else self.mceliece_ciphertext
            if not payload:
                print("No McEliece ciphertext available to decrypt.")
                return None
            parsed = json.loads(payload) if isinstance(payload, str) else payload
            s_inv = self.mceliece_keys["s_inv"]
            inv_perm = self.mceliece_keys["inv_perm"]
            syn_map = {tuple(h_mat[r][c] for r in range(3)): c for c in range(7)}
            nibbles = []
            for block in parsed["blocks"]:
                unperm = [block[inv_perm[k]] for k in range(7)]
                syn = tuple(sum(h_mat[r][k] * unperm[k] for k in range(7)) % 2 for r in range(3))
                if syn in syn_map:
                    unperm[syn_map[syn]] ^= 1
                msg_bits = [sum(unperm[r] * s_inv[r][c] for r in range(4)) % 2 for c in range(4)]
                nibbles.append((msg_bits[0] << 3) | (msg_bits[1] << 2) | (msg_bits[2] << 1) | msg_bits[3])
            raw = bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles) - 1, 2))
            plaintext = raw.decode('utf-8', errors='replace')
            print(f"McEliece decrypted: {plaintext}")
            return plaintext
        else:
            print(f"Code-based crypto ({operation}) not supported.")
            return None

    # Post-quantum key exchange (educational LWE / Kyber-style KEM)
    def post_quantum_key_exchange(self, protocol='kyber'):
        if protocol != 'kyber':
            print(f"Post-quantum key exchange ({protocol}) not supported. Try 'kyber'.")
            return None
        alice = self._lwe_keygen()
        bob_secret_bytes = secrets.token_bytes(32)
        bob_bits = ''.join(format(b, '08b') for b in bob_secret_bytes)
        ct = self._lwe_encrypt_bits(bob_bits, alice["A"], alice["b"], alice["q"])
        alice_bits = self._lwe_decrypt_bits(ct, alice["s"], alice["q"])
        alice_secret_bytes = bytes(int(alice_bits[i:i + 8], 2) for i in range(0, 256, 8))
        bob_key = hashlib.sha256(bob_secret_bytes).hexdigest()
        alice_key = hashlib.sha256(alice_secret_bytes).hexdigest()
        print(f"Kyber-style LWE KEM completed.")
        print(f"Bob shared key:   {bob_key}")
        print(f"Alice shared key: {alice_key}")
        print(f"Keys match:       {bob_key == alice_key}")
        return {"alice_key": alice_key, "bob_key": bob_key, "match": bob_key == alice_key}

    #  SECURITY CONSIDERATIONS 
    # Constant-time comparison for sensitive data (prevents timing attacks)
    def constant_time_compare(self, val1, val2):
        return py_hmac.compare_digest(val1, val2)

    # Store key securely in memory (optionally to file)
    def secure_key_store(self, key_name, key_value):
        self.secure_storage[key_name] = key_value

    # Load key from secure storage
    def secure_key_load(self, key_name):
        return self.secure_storage.get(key_name)

    #  UTILITIES 
    # Generate a random key of given type and length
    def generate_random_key(self, length=10, key_type="alpha"):
        if key_type == "alpha":
            chars = string.ascii_letters
        elif key_type == "alphanum":
            chars = string.ascii_letters + string.digits
        else:
            chars = string.ascii_letters + string.digits + string.punctuation
        return ''.join(secrets.choice(chars) for _ in range(length))

    # Reverse the input text
    def reverse_text(self, text):
        return text[::-1]

    # Show basic statistics about the text
    def text_statistics(self, text):
        print(f"Length: {len(text)}")
        print(f"Alphabetic: {sum(c.isalpha() for c in text)}")
        print(f"Digits: {sum(c.isdigit() for c in text)}")
        print(f"Whitespace: {sum(c.isspace() for c in text)}")
        print(f"Unique chars: {len(set(text))}")

    # Simulate timing attack by measuring function execution time
    def timing_attack_simulation(self, func, *args, **kwargs):
        start = time.perf_counter()
        result = func(*args, **kwargs)
        end = time.perf_counter()
        print(f"Execution time: {(end-start)*1e6:.2f} us")
        return result

    # Differential cryptanalysis (educational 4-bit S-box DDT & subkey recovery demo)
    def differential_cryptanalysis(self, cipher_type='aes'):
        sbox = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]
        inv_sbox = [0] * 16
        for idx, val in enumerate(sbox):
            inv_sbox[val] = idx

        ddt = [[0] * 16 for _ in range(16)]
        for dx in range(16):
            for x in range(16):
                dy = sbox[x] ^ sbox[x ^ dx]
                ddt[dx][dy] += 1

        ranked = sorted(
            ((ddt[dx][dy], dx, dy) for dx in range(1, 16) for dy in range(1, 16)),
            reverse=True
        )
        best_count, best_dx, best_dy = ranked[0]
        k0, k1 = secrets.randbelow(16), secrets.randbelow(16)

        scores = Counter()
        for count, dx, dy in ranked[:3]:
            for p in range(16):
                c1 = sbox[p ^ k0] ^ k1
                c2 = sbox[(p ^ dx) ^ k0] ^ k1
                if (c1 ^ c2) == dy:
                    for cand_k in range(16):
                        if (inv_sbox[c1 ^ cand_k] ^ inv_sbox[c2 ^ cand_k]) == dx:
                            scores[cand_k] += 1

        recovered_k1 = scores.most_common(1)[0][0]
        print(f"Differential Cryptanalysis Demo ({cipher_type.upper()} wide-trail contrast):")
        print(f"Best 4-bit S-box differential: dx=0x{best_dx:X} -> dy=0x{best_dy:X} (prob {best_count}/16 = {best_count/16:.2f})")
        print(f"Actual subkey: 0x{k1:X} | Recovered subkey: 0x{recovered_k1:X} (match: {recovered_k1 == k1})")
        print("Note: Real AES uses an 8-bit S-box (max prob 4/256) across 10-14 rounds to defeat differential trails.")
        return {"best_dx": best_dx, "best_dy": best_dy, "prob": best_count / 16, "actual_k1": k1, "recovered_k1": recovered_k1}

    # Dictionary attack demonstration (weak key checks on Fernet vs randomized RSA-OAEP)
    def dictionary_attack(self, ciphertext, attack_type='fernet', candidates=None):
        default_words = [
            "password", "123456", "admin", "secret", "letmein", "qwerty",
            "welcome", "test", "crypto", "pass123", "abc123", "monkey"
        ]
        wordlist = list(candidates) if candidates else default_words
        if attack_type == 'fernet':
            token_bytes = ciphertext.encode('utf-8')
            for word in wordlist:
                derived_key = base64.urlsafe_b64encode(hashlib.sha256(word.encode('utf-8')).digest())
                for candidate_key in (derived_key, word.encode('utf-8')):
                    try:
                        plaintext = Fernet(candidate_key).decrypt(token_bytes).decode('utf-8')
                        print(f"Match found! Weak password/key: '{word}' -> Plaintext: {plaintext}")
                        return {"matched": word, "plaintext": plaintext}
                    except Exception:
                        continue
            print("No match in sample dictionary (random 256-bit Fernet keys and salted KDFs resist dictionary checks).")
            return None
        elif attack_type == 'rsa':
            key = self.rsa_key if self.rsa_key else RSA.generate(2048)
            cipher = PKCS1_OAEP.new(key.publickey())
            sample1 = cipher.encrypt(b"password").hex()[:32]
            sample2 = cipher.encrypt(b"password").hex()[:32]
            print("RSA-OAEP resists dictionary attacks via randomized padding and 2048-bit prime factoring hardness.")
            print(f"Same plaintext 'password' encrypted twice produces different ciphertexts:")
            print(f"  Ciphertext 1: {sample1}...")
            print(f"  Ciphertext 2: {sample2}...")
            return {"oaep_randomized": sample1 != sample2}
        else:
            print(f"Dictionary attack type ({attack_type}) not supported. Use 'fernet' or 'rsa'.")
            return None

    # Side-channel simulation (timing leakage vs constant-time comparison / RSA blinding)
    def side_channel_simulation(self, cipher_type='aes'):
        iterations = 3000
        if cipher_type == 'aes':
            secret_tag = "a" * 32
            early_mismatch = "b" + "a" * 31
            late_mismatch = "a" * 31 + "b"

            def naive_equal(a, b):
                if len(a) != len(b):
                    return False
                for x, y in zip(a, b):
                    if x != y:
                        return False
                return True

            def bench(fn, left, right):
                t0 = time.perf_counter_ns()
                for _ in range(iterations):
                    fn(left, right)
                return (time.perf_counter_ns() - t0) / (iterations * 1000.0)

            naive_early = bench(naive_equal, secret_tag, early_mismatch)
            naive_late = bench(naive_equal, secret_tag, late_mismatch)
            ct_early = bench(self.constant_time_compare, secret_tag, early_mismatch)
            ct_late = bench(self.constant_time_compare, secret_tag, late_mismatch)
            print("Side-Channel Timing Simulation (MAC/Tag Comparison, avg us/call):")
            print(f"  Naive early-exit  (0-byte match vs 31-byte match): {naive_early:.3f} us vs {naive_late:.3f} us")
            print(f"  Constant-time     (0-byte match vs 31-byte match): {ct_early:.3f} us vs {ct_late:.3f} us")
            return {"naive_early_us": naive_early, "naive_late_us": naive_late, "const_early_us": ct_early, "const_late_us": ct_late}
        elif cipher_type == 'rsa':
            modulus = (1 << 255) - 19
            base = 123456789
            low_hw_exp = (1 << 16) + 1
            high_hw_exp = (1 << 17) - 1

            def square_and_multiply_ops(exp):
                bits = bin(exp)[2:]
                squares = len(bits) - 1
                multiplies = bits[1:].count('1')
                return squares, multiplies

            sq_low, mul_low = square_and_multiply_ops(low_hw_exp)
            sq_high, mul_high = square_and_multiply_ops(high_hw_exp)
            t0 = time.perf_counter_ns()
            for _ in range(500):
                pow(base, low_hw_exp, modulus)
            t_low = (time.perf_counter_ns() - t0) / 500_000.0
            t0 = time.perf_counter_ns()
            for _ in range(500):
                pow(base, high_hw_exp, modulus)
            t_high = (time.perf_counter_ns() - t0) / 500_000.0
            print("Side-Channel Timing Simulation (RSA Square-and-Multiply Exponent Leakage):")
            print(f"  Low Hamming weight  exp (0x{low_hw_exp:x}): {sq_low} squares, {mul_low} multiplies ({t_low:.3f} us)")
            print(f"  High Hamming weight exp (0x{high_hw_exp:x}): {sq_high} squares, {mul_high} multiplies ({t_high:.3f} us)")
            print("  Defense: RSA blinding and Montgomery ladder equalize exponentiation operations.")
            return {"low_mul": mul_low, "high_mul": mul_high, "t_low_us": t_low, "t_high_us": t_high}
        else:
            print(f"Side-channel simulation for {cipher_type} not supported. Use 'aes' or 'rsa'.")
            return None

    # Key exchange protocol (ECDH / RFC 3526 2048-bit DH)
    def key_exchange(self, protocol='ecdh'):
        if protocol == 'ecdh':
            alice_priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
            bob_priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
            alice_secret = alice_priv.exchange(ec.ECDH(), bob_priv.public_key())
            bob_secret = bob_priv.exchange(ec.ECDH(), alice_priv.public_key())
        elif protocol == 'dh':
            # RFC 3526 2048-bit MODP Group 14 prime
            rfc3526_p_hex = (
                "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
                "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
                "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
                "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
                "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
                "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
                "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
                "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
                "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
            )
            p = int(rfc3526_p_hex, 16)
            g = 2
            a_priv = secrets.randbits(256)
            b_priv = secrets.randbits(256)
            a_pub = pow(g, a_priv, p)
            b_pub = pow(g, b_priv, p)
            alice_secret = pow(b_pub, a_priv, p).to_bytes(256, 'big')
            bob_secret = pow(a_pub, b_priv, p).to_bytes(256, 'big')
        else:
            print(f"Key exchange protocol ({protocol}) not supported. Use 'dh' or 'ecdh'.")
            return None

        hkdf_info = b'advance-crypto-tool-kex'
        alice_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=hkdf_info).derive(alice_secret)
        bob_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=hkdf_info).derive(bob_secret)
        match = (alice_key == bob_key)
        print(f"{protocol.upper()} Key Exchange Completed:")
        print(f"  Alice derived key: {alice_key.hex()}")
        print(f"  Bob derived key:   {bob_key.hex()}")
        print(f"  Shared keys match: {match}")
        return {"protocol": protocol, "alice_key": alice_key.hex(), "bob_key": bob_key.hex(), "match": match}

def _read_key_input(prompt):
    first_line = input(prompt).strip()
    if not first_line:
        return None
    if os.path.isfile(first_line):
        with open(first_line, "r", encoding="utf-8") as f:
            return f.read()
    if first_line.startswith("-----BEGIN"):
        lines = [first_line]
        while True:
            line = input()
            lines.append(line)
            if line.strip().startswith("-----END"):
                break
        return "\n".join(lines)
    return first_line

def main():
    crypto = IntermediateCryptoTool()
    
    while True:
        try:
            print(f"\n{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}              ENCRYPTION & DECRYPTION TOOL{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
            print("\nCLASSIC CIPHERS:")
            print("-"*20)
            print("1.  Caesar Cipher (Enhanced)")
            print("2.  Vigenère Cipher") 
            print("3.  Playfair Cipher")
            print("4.  Rail Fence Cipher")
            print("5.  Atbash Cipher")
            print("6.  ROT13")
            
            print("\nENCODING/DECODING:")
            print("-"*20)
            print("7.  Base64")
            print("8.  Hexadecimal")
            print("9.  Binary")
            print("10. Morse Code")
            
            print("\nHASH FUNCTIONS:")
            print("-"*20)
            print("11. Hash Text (MD5, SHA1, SHA256, etc.)")
            
            print("\nANALYSIS TOOLS:")
            print("-"*20)
            print("12. Frequency Analysis")
            print("13. Language Detection")
            print("14. Text Statistics")
            
            print("\nBRUTE FORCE TOOLS:")
            print("-"*20)
            print("15. Caesar Brute Force")
            print("16. Vigenère Key Length Analysis")
            
            print("\nUTILITIES:")
            print("-"*20)
            print("17. Generate Random Key")
            print("18. Reverse Text")
            
            print("\nMODERN ENCRYPTION:")
            print("-"*20)
            print("19. Fernet (Encrypt/Decrypt)")
            print("20. RSA (Encrypt/Decrypt)")
            print("21. Generate New Keys")
            
            print("\nCRYPTOANALYSIS & ADVANCED BREAKING:")
            print("-"*20)
            print("22. Kasiski Examination (Vigenère)")
            print("23. Chi-squared Substitution Analysis")
            print("24. Dictionary Attack (Modern Encryption)")
            print("25. Side-channel Simulation")
            print("26. Differential Cryptanalysis")
            
            print("\nMODERN CRYPTOGRAPHIC PROTOCOLS:")
            print("-"*20)
            print("27. Digital Signature")
            print("28. Key Exchange Protocol")
            print("29. HMAC (MAC)")
            print("30. Password-based Encryption")
            print("31. Elliptic Curve Cryptography")
            
            print("\nSTEGANOGRAPHY & DATA HIDING:")
            print("-"*20)
            print("32. Image Steganography")
            print("33. Audio Steganography")
            print("34. Text Steganography")
            print("35. File Format Steganography")
            
            print("\nADVANCED ANALYSIS TOOLS:")
            print("-"*20)
            print("36. Entropy Analysis")
            print("37. N-gram Analysis")
            print("38. Markov Chain Analysis")
            print("39. Statistical Cipher Identification")
            print("40. Frequency Visualization")
            
            print("\nQUANTUM-RESISTANT CRYPTOGRAPHY:")
            print("-"*20)
            print("41. Lattice-based Crypto")
            print("42. Hash-based Signature")
            print("43. Code-based Crypto")
            print("44. Post-Quantum Key Exchange")
            print("-"*20)
            print("45. Exit")
            print("-"*70)
            
            choice = input("Enter your choice (1-45): ").strip()
            
            try:
                if choice == "1":
                    operation = input("Encrypt or Decrypt? (e/d): ").lower()
                    text = input("Enter text: ")
                    shift = int(input("Enter shift value: "))
                    if operation == 'e':
                        result = crypto.caesar_encrypt(text, shift)
                        print(f" Encrypted: {result}")
                    else:
                        result = crypto.caesar_decrypt(text, shift)
                        print(f" Decrypted: {result}")
                
                elif choice == "2":
                    operation = input("Encrypt or Decrypt? (e/d): ").lower()
                    text = input("Enter text: ")
                    key = input("Enter key: ")
                    if operation == 'e':
                        result = crypto.vigenere_encrypt(text, key)
                        print(f" Encrypted: {result}")
                    else:
                        result = crypto.vigenere_decrypt(text, key)
                        print(f" Decrypted: {result}")
                
                elif choice == "3":
                    operation = input("Encrypt or Decrypt? (e/d): ").lower()
                    text = input("Enter text: ")
                    key = input("Enter key: ")
                    if operation == 'e':
                        result = crypto.playfair_encrypt(text, key)
                        print(f" Encrypted: {result}")
                    else:
                        result = crypto.playfair_decrypt(text, key)
                        print(f" Decrypted: {result}")
                
                elif choice == "4":
                    operation = input("Encrypt or Decrypt? (e/d): ").lower()
                    text = input("Enter text: ")
                    rails = int(input("Enter number of rails: "))
                    if operation == 'e':
                        result = crypto.rail_fence_encrypt(text, rails)
                        print(f" Encrypted: {result}")
                    else:
                        result = crypto.rail_fence_decrypt(text, rails)
                        print(f" Decrypted: {result}")
                
                elif choice == "5":
                    operation = input("Encrypt or Decrypt? (e/d): ").lower()
                    text = input("Enter text: ")
                    result = crypto.atbash_encrypt(text)
                    print(f" Atbash result: {result}")
                
                elif choice == "6":
                    text = input("Enter text: ")
                    result = crypto.rot13_encrypt(text)
                    print(f" ROT13 result: {result}")
                
                elif choice == "7":
                    operation = input("Encode or Decode? (e/d): ").lower()
                    text = input("Enter text: ")
                    if operation == 'e':
                        result = crypto.base64_encode(text)
                        print(f" Base64 encoded: {result}")
                    else:
                        result = crypto.base64_decode(text)
                        print(f" Base64 decoded: {result}")
                
                elif choice == "8":
                    operation = input("Encode or Decode? (e/d): ").lower()
                    text = input("Enter text: ")
                    if operation == 'e':
                        result = crypto.hex_encode(text)
                        print(f" Hex encoded: {result}")
                    else:
                        result = crypto.hex_decode(text)
                        print(f" Hex decoded: {result}")
                
                elif choice == "9":
                    operation = input("Encode or Decode? (e/d): ").lower()
                    text = input("Enter text: ")
                    if operation == 'e':
                        result = crypto.binary_encode(text)
                        print(f" Binary encoded: {result}")
                    else:
                        result = crypto.binary_decode(text)
                        print(f" Binary decoded: {result}")
                
                elif choice == "10":
                    operation = input("Encode or Decode? (e/d): ").lower()
                    text = input("Enter text: ")
                    if operation == 'e':
                        result = crypto.morse_encode(text)
                        print(f" Morse encoded: {result}")
                    else:
                        result = crypto.morse_decode(text)
                        print(f" Morse decoded: {result}")
                
                elif choice == "11":
                    text = input("Enter text to hash: ")
                    algorithm = input("Enter algorithm (md5/sha1/sha224/sha256/sha384/sha512): ").lower()
                    result = crypto.hash_text(text, algorithm)
                    print(f" {algorithm.upper()} hash: {result}")
                
                elif choice == "12":
                    text = input("Enter text for frequency analysis: ")
                    crypto.frequency_analysis(text)
                
                elif choice == "13":
                    text = input("Enter text for language detection: ")
                    result = crypto.detect_language(text)
                    print(f" Language detection: {result}")
                
                elif choice == "14":
                    text = input("Enter text for statistics: ")
                    crypto.text_statistics(text)
                
                elif choice == "15":
                    text = input("Enter encrypted text for Caesar brute force: ")
                    crypto.brute_force_caesar(text)
                
                elif choice == "16":
                    text = input("Enter encrypted text for Vigenère analysis: ")
                    crypto.brute_force_vigenere_key_length(text)
                
                elif choice == "17":
                    length = int(input("Enter key length (default 10): ") or "10")
                    key_type = input("Key type (alpha/alphanum/all) [default: alpha]: ").lower() or "alpha"
                    key = crypto.generate_random_key(length, key_type)
                    print(f" Random key: {key}")
                
                elif choice == "18":
                    text = input("Enter text to reverse: ")
                    result = crypto.reverse_text(text)
                    print(f" Reversed: {result}")
                
                elif choice == "19":
                    op = input("Encrypt or Decrypt? (e/d): ").lower()
                    if op == "e":
                        text = input("Enter text for Fernet encryption: ")
                        try:
                            result = crypto.fernet_encrypt(text)
                            print(f" Fernet encrypted: {result}")
                        except Exception as e:
                            print(f" Error: {e}")
                    elif op == "d":
                        text = input("Enter Fernet encrypted text: ")
                        try:
                            result = crypto.fernet_decrypt(text)
                            print(f" Fernet decrypted: {result}")
                        except Exception as e:
                            print(f" Error: {e}")
                    else:
                        print(" Invalid operation. Use 'e' or 'd'.")
                elif choice == "20":
                    op = input("Encrypt or Decrypt? (e/d): ").lower()
                    if op == "e":
                        text = input("Enter text for RSA encryption: ")
                        public_key = _read_key_input("Enter public key or PEM file path (leave blank for default key): ")
                        try:
                            result = crypto.rsa_encrypt(text, public_key)
                            print(f" RSA encrypted: {result}")
                        except Exception as e:
                            print(f" Error: {e}")
                    elif op == "d":
                        text = input("Enter RSA encrypted hex string: ")
                        private_key = _read_key_input("Enter private key or PEM file path (leave blank for default key): ")
                        try:
                            result = crypto.rsa_decrypt(text, private_key)
                            print(f" RSA decrypted: {result}")
                        except Exception as e:
                            print(f" Error: {e}")
                    else:
                        print(" Invalid operation. Use 'e' or 'd'.")
                elif choice == "21":
                    size = int(input("Enter key size (default 2048): ") or "2048")
                    try:
                        keys = crypto.generate_rsa_keypair(size)
                        print("Generated RSA Key Pair:")
                        print("-" * 50)
                        print(f"Private Key:\n{keys['private']}")
                        print(f"Public Key:\n{keys['public']}")
                    except Exception as e:
                        print(f" Error: {e}")

                elif choice == "22":
                    text = input("Enter ciphertext for Kasiski examination: ")
                    crypto.kasiski_examination(text)
                elif choice == "23":
                    text = input("Enter ciphertext for chi-squared analysis: ")
                    crypto.chi_squared_substitution(text)
                elif choice == "24":
                    text = input("Enter ciphertext for dictionary attack: ")
                    attack_type = input("Type (fernet/rsa): ").lower()
                    crypto.dictionary_attack(text, attack_type)
                elif choice == "25":
                    cipher_type = input("Cipher type (aes/rsa): ").lower()
                    crypto.side_channel_simulation(cipher_type)
                elif choice == "26":
                    cipher_type = input("Cipher type (aes): ").lower()
                    crypto.differential_cryptanalysis(cipher_type)
                elif choice == "27":
                    msg = input("Enter message for digital signature: ")
                    algo = input("Algorithm (rsa/ecdsa/eddsa): ").lower()
                    crypto.digital_signature(msg, algo)
                elif choice == "28":
                    protocol = input("Protocol (dh/ecdh): ").lower()
                    crypto.key_exchange(protocol)
                elif choice == "29":
                    msg = input("Enter message for HMAC: ")
                    key = input("Enter key: ")
                    algo = input("Algorithm (sha256/sha512): ").lower()
                    crypto.hmac_mac(msg, key, algo)
                elif choice == "30":
                    password = input("Enter password: ")
                    data = input("Enter data to encrypt: ")
                    algo = input("Algorithm (pbkdf2/argon2/scrypt): ").lower()
                    crypto.password_based_encryption(password, data, algo)
                elif choice == "31":
                    op = input("Operation (keygen/sign/verify): ").lower()
                    curve = input("Curve (secp256k1/secp256r1/secp384r1/secp521r1) [default: secp256k1]: ").lower() if op == "keygen" else "secp256k1"
                    crypto.elliptic_curve_crypto(op, curve or "secp256k1")
                elif choice == "32":
                    img = input("Image path: ")
                    mode = input("Mode (hide/extract): ").lower()
                    msg = input("Message: ") if mode == "hide" else ""
                    crypto.image_steganography(img, msg, mode)
                elif choice == "33":
                    audio = input("Audio path: ")
                    mode = input("Mode (hide/extract): ").lower()
                    msg = input("Message: ") if mode == "hide" else ""
                    crypto.audio_steganography(audio, msg, mode)
                elif choice == "34":
                    text = input("Text: ")
                    mode = input("Mode (hide/extract): ").lower()
                    msg = input("Message: ") if mode == "hide" else ""
                    crypto.text_steganography(text, msg, mode)
                elif choice == "35":
                    file = input("File path: ")
                    mode = input("Mode (hide/extract): ").lower()
                    msg = input("Message: ") if mode == "hide" else ""
                    crypto.file_format_steganography(file, msg, mode)
                elif choice == "36":
                    data = input("Enter data for entropy analysis: ")
                    crypto.entropy_analysis(data)
                elif choice == "37":
                    text = input("Enter text for n-gram analysis: ")
                    n = int(input("N value (default 2): ") or "2")
                    crypto.ngram_analysis(text, n)
                elif choice == "38":
                    text = input("Enter text for Markov chain analysis: ")
                    crypto.markov_chain_analysis(text)
                elif choice == "39":
                    text = input("Enter ciphertext for statistical cipher identification: ")
                    crypto.statistical_cipher_id(text)
                elif choice == "40":
                    text = input("Enter text for frequency visualization: ")
                    crypto.frequency_visualization(text)
                elif choice == "41":
                    op = input("Operation (keygen/encrypt/decrypt): ").lower()
                    data = None
                    if op == "encrypt":
                        data = input("Enter plaintext (default: Hello PQ): ") or None
                    elif op == "decrypt":
                        data = input("Enter ciphertext JSON (leave blank for last ciphertext): ").strip() or None
                    crypto.lattice_based_crypto(op, data)
                elif choice == "42":
                    op = input("Operation (sign/verify): ").lower()
                    msg = None
                    if op == "sign":
                        msg = input("Enter message to sign (default: Hello Lamport): ") or None
                    elif op == "verify":
                        msg = input("Enter message to verify (leave blank for last signed message): ") or None
                    crypto.hash_based_signature(op, msg)
                elif choice == "43":
                    op = input("Operation (keygen/encrypt/decrypt): ").lower()
                    data = None
                    if op == "encrypt":
                        data = input("Enter plaintext (default: Hello McEliece): ") or None
                    elif op == "decrypt":
                        data = input("Enter ciphertext JSON (leave blank for last ciphertext): ").strip() or None
                    crypto.code_based_crypto(op, data)
                elif choice == "44":
                    protocol = input("Protocol (kyber): ").lower()
                    crypto.post_quantum_key_exchange(protocol)
                elif choice == "45":
                    print(" Goodbye! Stay secure!")
                    break
                else:
                    print(" Invalid choice. Please enter a number between 1 and 45.")
            except ValueError as e:
                print(f" Invalid input: {e}")
            except Exception as e:
                print(f" An error occurred: {e}")
        except KeyboardInterrupt:
            print("\n Interrupted by user. Exiting.")
            break
        except Exception as e:
            print(f" Fatal error: {e}")

if __name__ == "__main__":
    main()
