import unittest
from server import app, socketio, user_public_keys, user_sessions, session_keys
from flask_socketio import SocketIOTestClient
from crypto import CryptoManager

class TestSecureChatServer(unittest.TestCase):
    def setUp(self):
        self.client1 = SocketIOTestClient(app, socketio)
        self.client2 = SocketIOTestClient(app, socketio)
        self.crypto1 = CryptoManager()
        self.crypto2 = CryptoManager()

        # Generate RSA key pairs for two users
        self.priv1, self.pub1 = self.crypto1.generate_rsa_key_pair()
        self.priv2, self.pub2 = self.crypto2.generate_rsa_key_pair()

        self.user1 = "alice"
        self.user2 = "bob"

        # Register users
        self.client1.emit('register', {
            'username': self.user1,
            'public_key': self.crypto1.serialize_public_key(self.pub1)
        })
        self.client2.emit('register', {
            'username': self.user2,
            'public_key': self.crypto2.serialize_public_key(self.pub2)
        })

    def tearDown(self):
        self.client1.disconnect()
        self.client2.disconnect()
        user_public_keys.clear()
        user_sessions.clear()
        session_keys.clear()

    def test_user_registration(self):
        self.assertIn(self.user1, user_public_keys)
        self.assertIn(self.user2, user_public_keys)

    def test_session_key_exchange(self):
        # User1 requests session key for communication with User2
        self.client1.emit('request_session_key', {
            'requester': self.user1,
            'recipient': self.user2
        })
        received = self.client1.get_received()
        self.assertTrue(any(r['name'] == 'session_key' for r in received))

    def test_send_receive_encrypted_message(self):
        # Setup session key manually for test
        session_key = self.crypto1.generate_aes_key()
        key_id = tuple(sorted([self.user1, self.user2]))
        session_keys[key_id] = {
            'session_key': session_key,
            'encrypted_for_' + self.user1: 'dummy1',
            'encrypted_for_' + self.user2: 'dummy2'
        }

        # Encrypt a message from user1 to user2
        message = "Hello Bob!"
        encrypted_message = self.crypto1.encrypt_with_aes(message, session_key)

        # User1 sends encrypted message to User2
        self.client1.emit('send_encrypted_message', {
            'recipient': self.user2,
            'sender': self.user1,
            'encrypted_message': encrypted_message
        })

        received = self.client2.get_received()
        self.assertTrue(any(r['name'] == 'receive_encrypted_message' for r in received))

    def test_error_handling_missing_keys(self):
        # Request session key with missing recipient
        self.client1.emit('request_session_key', {
            'requester': self.user1,
            'recipient': None
        })
        received = self.client1.get_received()
        self.assertTrue(any(r['name'] == 'error' for r in received))

        # Send encrypted message with missing recipient
        self.client1.emit('send_encrypted_message', {
            'recipient': None,
            'sender': self.user1,
            'encrypted_message': 'dummy'
        })
        received = self.client1.get_received()
        self.assertTrue(any(r['name'] == 'error' for r in received))

import time

class TestEndToEndCommunication(unittest.TestCase):
    def setUp(self):
        self.client1 = SocketIOTestClient(app, socketio)
        self.client2 = SocketIOTestClient(app, socketio)
        self.crypto1 = CryptoManager()
        self.crypto2 = CryptoManager()

        # Generate RSA key pairs for two users
        self.priv1, self.pub1 = self.crypto1.generate_rsa_key_pair()
        self.priv2, self.pub2 = self.crypto2.generate_rsa_key_pair()

        self.user1 = "alice"
        self.user2 = "bob"

        # Register users
        self.client1.emit('register', {
            'username': self.user1,
            'public_key': self.crypto1.serialize_public_key(self.pub1)
        })
        self.client2.emit('register', {
            'username': self.user2,
            'public_key': self.crypto2.serialize_public_key(self.pub2)
        })

    def tearDown(self):
        self.client1.disconnect()
        self.client2.disconnect()
        user_public_keys.clear()
        user_sessions.clear()
        session_keys.clear()

    def test_end_to_end_secure_communication(self):
        # User1 requests session key for communication with User2
        self.client1.emit('request_session_key', {
            'requester': self.user1,
            'recipient': self.user2
        })
        time.sleep(0.1)  # Wait for async event processing

        received1 = self.client1.get_received()
        received2 = self.client2.get_received()

        # Extract encrypted session keys
        session_key_msg1 = next((r for r in received1 if r['name'] == 'session_key'), None)
        session_key_msg2 = next((r for r in received2 if r['name'] == 'session_key'), None)

        self.assertIsNotNone(session_key_msg1, "User1 did not receive session key")
        self.assertIsNotNone(session_key_msg2, "User2 did not receive session key")

        encrypted_session_key1 = session_key_msg1['args'][0]['encrypted_session_key']
        encrypted_session_key2 = session_key_msg2['args'][0]['encrypted_session_key']

        # User1 decrypts session key
        session_key1 = self.crypto1.decrypt_with_rsa(encrypted_session_key1)
        self.crypto1.store_session_key(self.user2, session_key1.encode('latin1'))

        # User2 decrypts session key
        session_key2 = self.crypto2.decrypt_with_rsa(encrypted_session_key2)
        self.crypto2.store_session_key(self.user1, session_key2.encode('latin1'))

        # User1 encrypts a message
        original_message = "Hello Bob! This is a secure message."
        encrypted_message = self.crypto1.encrypt_message(original_message, self.user2)

        # User1 sends encrypted message to User2
        self.client1.emit('send_encrypted_message', {
            'recipient': self.user2,
            'sender': self.user1,
            'encrypted_message': encrypted_message
        })
        time.sleep(0.1)  # Wait for async event processing

        # User2 receives encrypted message
        received_messages = self.client2.get_received()
        encrypted_msg_event = next((r for r in received_messages if r['name'] == 'receive_encrypted_message'), None)
        self.assertIsNotNone(encrypted_msg_event, "User2 did not receive encrypted message")

        encrypted_msg = encrypted_msg_event['args'][0]['encrypted_message']

        # User2 decrypts the message
        decrypted_message = self.crypto2.decrypt_message(encrypted_msg, self.user1)

        self.assertEqual(decrypted_message, original_message, "Decrypted message does not match original")

if __name__ == '__main__':
    unittest.main()
