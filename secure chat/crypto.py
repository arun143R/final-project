import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding

class CryptoManager:
    def __init__(self):
        self.backend = default_backend()
        self.private_key = None
        self.public_key = None
        self.session_keys = {}  # Store session keys for different users/rooms

    def generate_rsa_key_pair(self, key_size=2048):
        """Generate RSA public-private key pair."""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=self.backend
        )
        self.public_key = self.private_key.public_key()
        return self.private_key, self.public_key

    def serialize_public_key(self, public_key=None):
        """Serialize public key to PEM format."""
        if public_key is None:
            public_key = self.public_key
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

    def deserialize_public_key(self, pem_data):
        """Deserialize PEM formatted public key."""
        return serialization.load_pem_public_key(
            pem_data.encode('utf-8'),
            backend=self.backend
        )

    def generate_aes_key(self, key_size=256):
        """Generate a random AES key."""
        return os.urandom(key_size // 8)

    def encrypt_with_rsa(self, data, public_key):
        """Encrypt data using RSA public key."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        encrypted = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(encrypted).decode('utf-8')

    def decrypt_with_rsa(self, encrypted_data):
        """Decrypt data using RSA private key."""
        if isinstance(encrypted_data, str):
            encrypted_data = base64.b64decode(encrypted_data.encode('utf-8'))
        
        decrypted = self.private_key.decrypt(
            encrypted_data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        # Return raw bytes instead of decoding to string
        return decrypted

    def encrypt_with_aes(self, data, key, iv=None):
        """Encrypt data using AES-CBC."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        if iv is None:
            iv = os.urandom(16)
        
        # Pad the data
        padder = sym_padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()
        
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        
        return base64.b64encode(iv + ciphertext).decode('utf-8')

    def decrypt_with_aes(self, encrypted_data, key):
        """Decrypt data using AES-CBC."""
        if isinstance(encrypted_data, str):
            encrypted_data = base64.b64decode(encrypted_data.encode('utf-8'))
        
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]
        
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Unpad the data
        unpadder = sym_padding.PKCS7(128).unpadder()
        data = unpadder.update(padded_data) + unpadder.finalize()
        
        return data.decode('utf-8')

    def exchange_session_key(self, recipient_public_key_pem):
        """Generate and encrypt a session key for a recipient."""
        session_key = self.generate_aes_key()
        recipient_public_key = self.deserialize_public_key(recipient_public_key_pem)
        encrypted_session_key = self.encrypt_with_rsa(session_key, recipient_public_key)
        return encrypted_session_key, session_key

    def store_session_key(self, username, session_key):
        """Store session key for a specific user."""
        self.session_keys[username] = session_key

    def get_session_key(self, username):
        """Retrieve session key for a specific user."""
        return self.session_keys.get(username)

    def encrypt_message(self, message, recipient_username):
        """Encrypt message using stored session key for recipient."""
        session_key = self.get_session_key(recipient_username)
        if not session_key:
            raise ValueError(f"No session key found for {recipient_username}")
        return self.encrypt_with_aes(message, session_key)

    def decrypt_message(self, encrypted_message, sender_username):
        """Decrypt message using stored session key for sender."""
        session_key = self.get_session_key(sender_username)
        if not session_key:
            raise ValueError(f"No session key found for {sender_username}")
        return self.decrypt_with_aes(encrypted_message, session_key)

# Utility functions for client-side JavaScript compatibility
def generate_rsa_key_pair_js():
    """Generate RSA key pair for JavaScript client."""
    crypto = CryptoManager()
    private_key, public_key = crypto.generate_rsa_key_pair()
    return {
        'private_key': crypto.serialize_private_key(private_key),
        'public_key': crypto.serialize_public_key(public_key)
    }

if __name__ == '__main__':
    # Test the cryptographic functions
    crypto = CryptoManager()
    
    # Generate RSA key pair
    private_key, public_key = crypto.generate_rsa_key_pair()
    print("RSA Key Pair Generated")
    
    # Test RSA encryption/decryption
    test_message = "Hello, secure world!"
    encrypted = crypto.encrypt_with_rsa(test_message, public_key)
    decrypted = crypto.decrypt_with_rsa(encrypted)
    print(f"RSA Test: {test_message} -> {decrypted}")
    
    # Test AES encryption/decryption
    aes_key = crypto.generate_aes_key()
    aes_encrypted = crypto.encrypt_with_aes(test_message, aes_key)
    aes_decrypted = crypto.decrypt_with_aes(aes_encrypted, aes_key)
    print(f"AES Test: {test_message} -> {aes_decrypted}")
