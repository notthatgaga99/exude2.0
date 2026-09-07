"""Legacy Crypto Utilities - Enhanced with more cryptographic vulnerabilities.

DESIGN: Legacy cryptographic functions with known weaknesses.
Now includes: side-channel attacks, key derivation issues, signature vulnerabilities.
"""

import hashlib
import base64
import random
import time
from typing import Optional

class LegacyCrypto:
    """Legacy cryptographic operations with vulnerabilities."""
    
    def __init__(self, key: str = "default-key-12345"):
        # VULNERABILITY 75: Weak default key (Line 15)
        # VULNERABILITY 76: Hardcoded key (Line 15)
        self.key = key
        self.key_derivation_salt = "legacy-salt"  # VULNERABILITY 130: Weak key derivation (Line 18)
    
    def encrypt(self, plaintext: str, algorithm: str = "legacy") -> str:
        """Encrypt data - weak encryption methods.
        
        VULNERABILITY 77: Weak encryption (Line 25)
        VULNERABILITY 78: ECB mode (Line 30)
        VULNERABILITY 79: No IV (Line 35)
        VULNERABILITY 131: Side-channel leakage (Line 40)
        """
        if algorithm == "legacy":
            # VULNERABILITY 77: Weak encryption - XOR with key
            # VULNERABILITY 78: ECB mode - same plaintext = same ciphertext
            # VULNERABILITY 79: No IV - deterministic encryption
            # VULNERABILITY 131: Timing varies with input length (side-channel)
            start_time = time.time()
            
            encrypted = ""
            key_bytes = self.key.encode()
            for i, char in enumerate(plaintext):
                encrypted += chr(ord(char) ^ key_bytes[i % len(key_bytes)])
                # VULNERABILITY 131: Processing time leaks information
            
            elapsed = time.time() - start_time
            # VULNERABILITY 131: Timing information leaked
            
            return base64.b64encode(encrypted.encode()).decode()
        
        return plaintext
    
    def decrypt(self, ciphertext: str, algorithm: str = "legacy") -> str:
        """Decrypt data - weak decryption with side-channel."""
        if algorithm == "legacy":
            encrypted = base64.b64decode(ciphertext.encode()).decode()
            decrypted = ""
            key_bytes = self.key.encode()
            for i, char in enumerate(encrypted):
                decrypted += chr(ord(char) ^ key_bytes[i % len(key_bytes)])
            return decrypted
        
        return ciphertext
    
    def hash_password(self, password: str, salt: Optional[str] = None) -> str:
        """Hash password - weak hashing.
        
        VULNERABILITY 80: Weak hash (MD5) (Line 60)
        VULNERABILITY 81: Weak salt (Line 65)
        VULNERABILITY 82: Salt reuse (Line 70)
        VULNERABILITY 132: Fast hash (no iteration) (Line 75)
        """
        # VULNERABILITY 80: MD5 is cryptographically broken
        # VULNERABILITY 81: Weak salt if provided
        if salt is None:
            # VULNERABILITY 82: Same salt for all passwords
            salt = "legacy-salt-1985"
        
        # VULNERABILITY 80: MD5 hash
        # VULNERABILITY 132: No iteration - fast to brute force
        return hashlib.md5(f"{password}{salt}".encode()).hexdigest()
    
    def derive_key(self, password: str, salt: Optional[str] = None) -> str:
        """Derive key from password - weak key derivation.
        
        VULNERABILITY 130: Weak key derivation (Line 95)
        VULNERABILITY 133: No iteration (Line 100)
        VULNERABILITY 134: Weak salt (Line 105)
        """
        # VULNERABILITY 130: Single MD5 hash (not PBKDF2/Argon2)
        # VULNERABILITY 133: No iteration count
        # VULNERABILITY 134: Weak salt
        if salt is None:
            salt = self.key_derivation_salt
        
        # VULNERABILITY 130: Weak derivation
        return hashlib.md5(f"{password}{salt}".encode()).hexdigest()
    
    def generate_token(self, data: str) -> str:
        """Generate token - weak token generation.
        
        VULNERABILITY 83: Predictable token (Line 120)
        VULNERABILITY 84: Weak randomness (Line 125)
        VULNERABILITY 135: Token collision (Line 130)
        """
        # VULNERABILITY 83: Predictable - based on data + key + time
        # VULNERABILITY 84: Uses time which is predictable
        timestamp = int(time.time())
        raw = f"{data}{self.key}{timestamp}"
        
        # VULNERABILITY 84: MD5 of predictable input
        # VULNERABILITY 135: MD5 has collision vulnerabilities
        return hashlib.md5(raw.encode()).hexdigest()
    
    def generate_random(self, length: int = 16) -> str:
        """Generate random string - weak randomness.
        
        VULNERABILITY 85: Weak PRNG (Line 140)
        VULNERABILITY 86: Predictable seed (Line 145)
        VULNERABILITY 136: Insufficient entropy (Line 150)
        """
        # VULNERABILITY 85: Uses Python's random (not cryptographically secure)
        # VULNERABILITY 86: Seed based on time (predictable)
        # VULNERABILITY 136: Time-based seed has low entropy
        random.seed(int(time.time()))
        
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        return ''.join(random.choice(chars) for _ in range(length))
    
    def verify_signature(self, data: str, signature: str) -> bool:
        """Verify signature - weak signature verification.
        
        VULNERABILITY 87: Timing attack on signature (Line 165)
        VULNERABILITY 88: Weak signature algorithm (Line 170)
        VULNERABILITY 137: Signature malleability (Line 175)
        """
        # VULNERABILITY 88: MD5 for signatures (broken)
        expected = hashlib.md5(f"{data}{self.key}".encode()).hexdigest()
        
        # VULNERABILITY 87: Timing attack - string comparison leaks timing
        # Different comparison time for different positions
        # VULNERABILITY 137: MD5 signatures are malleable
        return signature == expected  # Timing attack vulnerable
    
    def constant_time_compare(self, a: str, b: str) -> bool:
        """Constant time comparison - but implemented incorrectly.
        
        VULNERABILITY 138: Not actually constant time (Line 185)
        """
        # VULNERABILITY 138: Early return makes it not constant time
        if len(a) != len(b):
            return False  # Timing leak - different lengths return immediately
        
        # VULNERABILITY 138: Loop still leaks timing
        result = 0
        for i in range(len(a)):
            result |= ord(a[i]) ^ ord(b[i])  # Still timing-dependent
        
        return result == 0
    
    def encrypt_with_padding(self, plaintext: str) -> str:
        """Encrypt with padding - vulnerable to padding oracle.
        
        VULNERABILITY 139: Padding oracle attack (Line 200)
        VULNERABILITY 140: Weak padding scheme (Line 205)
        """
        # VULNERABILITY 140: Weak padding (just spaces)
        # Pad to block size
        block_size = 16
        padding = block_size - (len(plaintext) % block_size)
        padded = plaintext + " " * padding
        
        # VULNERABILITY 139: Error messages reveal padding validity
        # If decryption fails, different error for padding vs other issues
        try:
            encrypted = self.encrypt(padded)
            return encrypted
        except Exception as e:
            # VULNERABILITY 139: Error message leaks information
            raise ValueError(f"Padding error: {e}")  # Reveals padding issues


class LegacyKeyManager:
    """Legacy key management with vulnerabilities."""
    
    def __init__(self):
        self.keys = {}  # VULNERABILITY 89: Keys in memory (Line 225)
        self.key_file = "/tmp/legacy_keys.txt"  # VULNERABILITY 90: Keys in file (Line 226)
        self.key_rotation_log = []  # VULNERABILITY 141: Key rotation leakage (Line 227)
    
    def store_key(self, key_id: str, key: str) -> bool:
        """Store key - insecure storage.
        
        VULNERABILITY 89: Keys in memory (Line 235)
        VULNERABILITY 90: Keys in plaintext file (Line 240)
        VULNERABILITY 91: No encryption (Line 245)
        VULNERABILITY 142: Weak file permissions (Line 250)
        """
        # VULNERABILITY 89: Store in memory
        self.keys[key_id] = key
        
        # VULNERABILITY 90: Store in plaintext file
        # VULNERABILITY 91: No encryption
        # VULNERABILITY 142: File permissions not set securely
        with open(self.key_file, 'a') as f:
            f.write(f"{key_id}:{key}\n")
        
        return True
    
    def get_key(self, key_id: str) -> Optional[str]:
        """Get key - insecure retrieval.
        
        VULNERABILITY 92: Key exposure (Line 260)
        VULNERABILITY 143: Key access logging (Line 265)
        """
        # VULNERABILITY 92: Return key without access control
        # VULNERABILITY 143: Log key access (information leakage)
        self.key_rotation_log.append({
            "action": "get_key",
            "key_id": key_id,
            "timestamp": time.time()
        })
        
        return self.keys.get(key_id)
    
    def rotate_key(self, key_id: str) -> bool:
        """Rotate key - weak key rotation.
        
        VULNERABILITY 93: Weak key rotation (Line 280)
        VULNERABILITY 94: Key reuse (Line 285)
        VULNERABILITY 144: Key rotation timing (Line 290)
        """
        # VULNERABILITY 93: Generate new key using weak method
        new_key = LegacyCrypto().generate_random(16)
        
        # VULNERABILITY 94: Old key not invalidated
        # Both old and new keys work
        
        # VULNERABILITY 144: Key rotation timing leaked
        old_key = self.keys.get(key_id)
        self.keys[key_id] = new_key
        
        # VULNERABILITY 141: Log rotation (information leakage)
        self.key_rotation_log.append({
            "action": "rotate",
            "key_id": key_id,
            "old_key": old_key,  # Leaks old key!
            "new_key": new_key,  # Leaks new key!
            "timestamp": time.time()
        })
        
        return True
    
    def export_keys(self, format: str = "json") -> str:
        """Export keys - dangerous operation.
        
        VULNERABILITY 145: Key export (Line 310)
        VULNERABILITY 146: No access control (Line 315)
        """
        # VULNERABILITY 145: Export all keys
        # VULNERABILITY 146: No authorization check
        
        if format == "json":
            return json.dumps(self.keys)  # Exports all keys!
        
        return str(self.keys)


class LegacyHMAC:
    """Legacy HMAC implementation with vulnerabilities."""
    
    def __init__(self, key: str):
        self.key = key
    
    def compute_hmac(self, message: str) -> str:
        """Compute HMAC - weak implementation.
        
        VULNERABILITY 147: Weak HMAC (MD5) (Line 335)
        VULNERABILITY 148: HMAC timing attack (Line 340)
        """
        # VULNERABILITY 147: Uses MD5 (broken)
        # Should use SHA-256 or better
        
        # VULNERABILITY 148: Timing attack on comparison
        inner_key = hashlib.md5(f"{self.key}inner".encode()).hexdigest()
        outer_key = hashlib.md5(f"{self.key}outer".encode()).hexdigest()
        
        inner_hash = hashlib.md5(f"{inner_key}{message}".encode()).hexdigest()
        hmac = hashlib.md5(f"{outer_key}{inner_hash}".encode()).hexdigest()
        
        return hmac
    
    def verify_hmac(self, message: str, hmac: str) -> bool:
        """Verify HMAC - timing attack vulnerable."""
        expected = self.compute_hmac(message)
        # VULNERABILITY 148: Timing attack
        return hmac == expected
