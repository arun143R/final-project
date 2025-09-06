
import os
from flask import Flask, request
from flask_socketio import SocketIO, emit, join_room, leave_room
import eventlet
import json
from datetime import datetime
from crypto import CryptoManager

eventlet.monkey_patch()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
socketio = SocketIO(app, cors_allowed_origins="*")

import sqlite3

# In-memory store for user public keys, sessions, and session keys
user_public_keys = {}
user_sessions = {}
username_to_sid = {}  # New mapping from username to socket id
encrypted_message_logs = []
session_keys = {}  # Store session keys per user pair (tuple sorted)

crypto_manager = CryptoManager()

# Database setup
DATABASE = 'secure_chat.db'

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    # Create tables if not exist
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            public_key TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS rooms (
            room_name TEXT PRIMARY KEY
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS room_users (
            room_name TEXT NOT NULL,
            username TEXT NOT NULL,
            FOREIGN KEY (room_name) REFERENCES rooms (room_name),
            FOREIGN KEY (username) REFERENCES users (username),
            PRIMARY KEY (room_name, username)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS session_keys (
            room_name TEXT PRIMARY KEY,
            session_key BLOB NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS encrypted_session_keys (
            room_name TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_key TEXT NOT NULL,
            FOREIGN KEY (room_name) REFERENCES rooms (room_name),
            FOREIGN KEY (username) REFERENCES users (username),
            PRIMARY KEY (room_name, username)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_name TEXT NOT NULL,
            sender TEXT NOT NULL,
            encrypted_message TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (room_name) REFERENCES rooms (room_name),
            FOREIGN KEY (sender) REFERENCES users (username)
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def get_session_key_id(user1, user2):
    """Return a consistent tuple key for session keys storage."""
    return tuple(sorted([user1, user2]))

@app.route('/')
def index():
    return "Secure Chat Server is running."

@socketio.on('register')
def handle_register(data):
    """
    Register a user with their username and public key.
    data = {
        'username': str,
        'public_key': str (PEM format)
    }
    """
    username = data.get('username')
    public_key = data.get('public_key')
    if not username or not public_key:
        emit('error', {'message': 'Username and public_key required for registration.'})
        return
    user_public_keys[username] = public_key
    user_sessions[request.sid] = username
    username_to_sid[username] = request.sid  # Store reverse mapping
    emit('registered', {'message': f'User {username} registered successfully.'})
    print(f"[{datetime.now()}] User registered: {username}")

@socketio.on('request_session_key')
def handle_request_session_key(data):
    """
    Handle session key request for a room.
    data = {
        'requester': str,
        'room_name': str
    }
    """
    requester = data.get('requester')
    room_name = data.get('room_name')
    if not requester or not room_name:
        emit('error', {'message': 'Requester and room_name required for session key request.'})
        return

    conn = get_db_connection()
    cursor = conn.cursor()

    # Check if session key already exists for the room
    cursor.execute('SELECT session_key FROM session_keys WHERE room_name = ?', (room_name,))
    row = cursor.fetchone()
    if row:
        # Fetch encrypted session keys for requester
        cursor.execute('''
            SELECT encrypted_key FROM encrypted_session_keys
            WHERE room_name = ? AND username = ?
        ''', (room_name, requester))
        encrypted_key_row = cursor.fetchone()
        if encrypted_key_row:
            encrypted_session_key = encrypted_key_row['encrypted_key']
            emit('session_key', {
                'room_name': room_name,
                'encrypted_session_key': encrypted_session_key
            }, room=request.sid)
            conn.close()
            return

    # Generate new session key and encrypt for all users in the room
    session_key = crypto_manager.generate_aes_key()

    # Get all users in the room
    cursor.execute('SELECT username FROM room_users WHERE room_name = ?', (room_name,))
    users = cursor.fetchall()
    if not users:
        emit('error', {'message': f'No users found in room {room_name}.'})
        conn.close()
        return

    # Store session key for the room
    cursor.execute('INSERT OR REPLACE INTO session_keys (room_name, session_key) VALUES (?, ?)', (room_name, session_key))
    conn.commit()

    # Encrypt session key for each user and store
    for user_row in users:
        username = user_row['username']
        public_key = None
        cursor.execute('SELECT public_key FROM users WHERE username = ?', (username,))
        user_key_row = cursor.fetchone()
        if user_key_row:
            public_key = user_key_row['public_key']
        if not public_key:
            continue
        encrypted_key = crypto_manager.encrypt_with_rsa(session_key, crypto_manager.deserialize_public_key(public_key))
        cursor.execute('INSERT OR REPLACE INTO encrypted_session_keys (room_name, username, encrypted_key) VALUES (?, ?, ?)', (room_name, username, encrypted_key))
    conn.commit()
    conn.close()

    # Send encrypted session key to requester
    cursor = get_db_connection().cursor()
    cursor.execute('SELECT encrypted_key FROM encrypted_session_keys WHERE room_name = ? AND username = ?', (room_name, requester))
    encrypted_key_row = cursor.fetchone()
    if encrypted_key_row:
        encrypted_session_key = encrypted_key_row['encrypted_key']
        emit('session_key', {
            'room_name': room_name,
            'encrypted_session_key': encrypted_session_key
        }, room=request.sid)

@socketio.on('send_encrypted_message')
def handle_encrypted_message(data):
    """
    Relay encrypted message to the recipient.
    data = {
        'recipient': str,
        'sender': str,
        'encrypted_message': str (base64 or hex),
        'timestamp': str (optional)
    }
    """
    recipient = data.get('recipient')
    sender = data.get('sender')
    encrypted_message = data.get('encrypted_message')
    timestamp = data.get('timestamp') or datetime.utcnow().isoformat()

    if not recipient or not sender or not encrypted_message:
        emit('error', {'message': 'recipient, sender, and encrypted_message are required.'})
        return

    # Optionally log the encrypted message for persistence
    encrypted_message_logs.append({
        'recipient': recipient,
        'sender': sender,
        'encrypted_message': encrypted_message,
        'timestamp': timestamp
    })

    # Store message in DB
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO messages (sender, recipient, encrypted_message, timestamp)
        VALUES (?, ?, ?, ?)
    ''', (sender, recipient, encrypted_message, timestamp))
    conn.commit()
    conn.close()

    # Broadcast the encrypted message to the recipient only
    recipient_sid = username_to_sid.get(recipient)

    if recipient_sid:
        emit('receive_encrypted_message', {
            'sender': sender,
            'encrypted_message': encrypted_message,
            'timestamp': timestamp
        }, room=recipient_sid)
        print(f"[{datetime.now()}] Encrypted message from {sender} to {recipient}")
    else:
        emit('error', {'message': f'Recipient {recipient} not connected.'})

@socketio.on('get_public_key')
def handle_get_public_key(data):
    """
    Provide the public key of a requested user.
    data = {
        'username': str
    }
    """
    username = data.get('username')
    if not username:
        emit('error', {'message': 'Username required to get public key.'})
        return
    public_key = user_public_keys.get(username)
    if public_key:
        emit('public_key', {'username': username, 'public_key': public_key})
    else:
        emit('error', {'message': f'Public key for user {username} not found.'})

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000)
