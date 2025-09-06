#!/usr/bin/env python3
"""
Test script for cryptographic functions in the Secure Chat Application.
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from crypto import CryptoManager

def test_rsa_encryption_decryption():
    """Test RSA encryption and decryption."""
    print("Testing RSA Encryption/Decryption...")
    
    crypto = CryptoManager()
    
    # Generate RSA key pair
    private_key, public_key = crypto.generate_rsa_key_pair()
    print("✓ RSA key pair generated")
    
    # Test message
    test_message = "Hello, secure world! This is a test message for RSA encryption."
    
    # Encrypt with public key
    encrypted = crypto.encrypt_with_rsa(test_message, public_key)
    print("✓ Message encrypted with RSA")
    
    # Decrypt with private key
    decrypted = crypto.decrypt_with_rsa(encrypted)
    print("✓ Message decrypted with RSA")
    
    # Verify the message is correct
    assert decrypted == test_message, "RSA decryption failed - message mismatch"
    print("✓ RSA encryption/decryption test passed")
    print(f"Original: {test_message}")
    print(f"Decrypted: {decrypted}")
    print()

def test_aes_encryption_decryption():
    """Test AES encryption and decryption."""
    print("Testing AES Encryption/Decryption...")
    
    crypto = CryptoManager()
    
    # Generate AES key
    aes_key = crypto.generate_aes_key()
    print("✓ AES key generated")
    
    # Test message
    test_message = "Hello, secure world! This is a test message for AES encryption."
    
    # Encrypt with AES
    encrypted = crypto.encrypt_with_aes(test_message, aes_key)
    print("✓ Message encrypted with AES")
    
    # Decrypt with AES
    decrypted = crypto.decrypt_with_aes(encrypted, aes_key)
    print("✓ Message decrypted with AES")
    
    # Verify the message is correct
    assert decrypted == test_message, "AES decryption failed - message mismatch"
    print("✓ AES encryption/decryption test passed")
    print(f"Original: {test_message}")
    print(f"Decrypted: {decrypted}")
    print()

def test_hybrid_encryption():
    """Test hybrid encryption (RSA for key exchange, AES for message encryption)."""
    print("Testing Hybrid Encryption (RSA + AES)...")
    
    # Create two crypto managers (simulating two users)
    alice = CryptoManager()
    bob = CryptoManager()
    
    # Generate key pairs for both users
    alice_private, alice_public = alice.generate_rsa_key_pair()
    bob_private, bob_public = bob.generate_rsa_key_pair()
    print("✓ RSA key pairs generated for both users")
    
    # Alice wants to send a message to Bob
    test_message = "Hello Bob! This is a secret message from Alice."
    
    # Alice generates a session key and encrypts it with Bob's public key
    encrypted_session_key, session_key = alice.exchange_session_key(
        bob.serialize_public_key(bob_public)
    )
    print("✓ Session key generated and encrypted with Bob's public key")
    
    # Alice stores the session key for Bob
    alice.store_session_key("bob", session_key)
    
    # Alice encrypts the message with the session key
    encrypted_message = alice.encrypt_message(test_message, "bob")
    print("✓ Message encrypted with session key")
    
    # Bob receives the encrypted session key and decrypts it with his private key
    # (In real implementation, this would happen over the network)
    bob_session_key = bob.decrypt_with_rsa(encrypted_session_key)
    bob.store_session_key("alice", bob_session_key.encode('latin1'))
    
    # Bob decrypts the message with the session key
    decrypted_message = bob.decrypt_message(encrypted_message, "alice")
    print("✓ Message decrypted with session key")
    
    # Verify the message is correct
    assert decrypted_message == test_message, "Hybrid encryption test failed - message mismatch"
    print("✓ Hybrid encryption test passed")
    print(f"Original: {test_message}")
    print(f"Decrypted: {decrypted_message}")
    print()

def test_serialization():
    """Test public key serialization/deserialization."""
    print("Testing Public Key Serialization...")
    
    crypto = CryptoManager()
    
    # Generate key pair
    private_key, public_key = crypto.generate_rsa_key_pair()
    
    # Serialize public key
    pem_public_key = crypto.serialize_public_key(public_key)
    print("✓ Public key serialized to PEM format")
    
    # Deserialize public key
    deserialized_public_key = crypto.deserialize_public_key(pem_public_key)
    print("✓ Public key deserialized from PEM format")
    
    # Test that the deserialized key works for encryption
    test_message = "Test serialization"
    encrypted = crypto.encrypt_with_rsa(test_message, deserialized_public_key)
    decrypted = crypto.decrypt_with_rsa(encrypted)
    
    assert decrypted == test_message, "Serialization test failed"
    print("✓ Public key serialization/deserialization test passed")
    print()

def main():
    """Run all cryptographic tests."""
    print("=" * 60)
    print("SECURE CHAT APPLICATION - CRYPTOGRAPHIC TESTS")
    print("=" * 60)
    print()
    
    try:
        test_rsa_encryption_decryption()
        test_aes_encryption_decryption()
        test_hybrid_encryption()
        test_serialization()
        
        print("🎉 All cryptographic tests passed!")
        print("The encryption system is working correctly.")
        
    except Exception as e:
        print(f"❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
