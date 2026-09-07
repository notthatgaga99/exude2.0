"""
Edge Case: Weak cryptography and key management
"""
import hashlib
import base64

class WeakCryptoExample:
    """Example with weak cryptography"""
    
    def hash_password(self, password):
        """VULN: Weak hashing - MD5"""
        return hashlib.md5(password.encode()).hexdigest()
    
    def encrypt_data(self, data, key):
        """VULN: Weak encryption - base64 is not encryption"""
        # Base64 is encoding, not encryption
        encoded = base64.b64encode(data.encode())
        return encoded.decode()
    
    def generate_key(self):
        """VULN: Weak key generation"""
        import random
        # Weak random key
        key = ''.join([str(random.randint(0, 9)) for _ in range(8)])
        return key
    
    def store_key(self, key):
        """VULN: Key stored in plaintext"""
        with open('/tmp/key.txt', 'w') as f:
            f.write(key)  # VULN: Key in plaintext
