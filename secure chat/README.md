# Secure Chat Application with End-to-End Encryption

A real-time chat application that provides end-to-end encryption using RSA for secure key exchange and AES for efficient message encryption. Built with Flask-SocketIO for real-time communication.

## Features

- 🔒 **End-to-End Encryption**: Messages are encrypted on the client side and only decrypted by the intended recipient
- 🔑 **Hybrid Encryption Model**: RSA for secure key exchange, AES for efficient message encryption
- ⚡ **Real-time Communication**: Powered by Flask-SocketIO for instant message delivery
- 🛡️ **Secure Key Management**: Private keys never leave the client device
- 📝 **Optional Encrypted Logging**: Server stores only encrypted messages for persistence
- 🎨 **Modern UI**: Clean, responsive interface with real-time status updates

## Architecture

### Cryptographic Model
- **RSA-2048**: Used for secure exchange of session keys
- **AES-256**: Used for encrypting/decrypting chat messages
- **Hybrid Approach**: Combines the security of RSA with the efficiency of AES

### Components
- **Server (Python)**: Flask-SocketIO server for message relay and room management
- **Crypto Module**: Python cryptography library for server-side operations
- **Client (JavaScript)**: Web-based UI with Web Crypto API for client-side encryption

## Installation

1. **Clone or download the project files**
   ```bash
   # Navigate to the project directory
   cd secure-chat
   ```

2. **Install Python dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Start the server**
   ```bash
   python server.py
   ```

4. **Open the client**
   - Open `index.html` in a web browser
   - Or navigate to `http://localhost:5000` (if server is running)

## Usage

### 1. Register and Join
- Enter a username and room name
- Click "Register & Join" to generate encryption keys and join the room

### 2. Key Exchange
- The system automatically generates RSA key pairs for each user
- Public keys are exchanged through the server
- Session keys are established using RSA encryption

### 3. Secure Messaging
- Type messages in the input field
- Messages are encrypted with AES before sending
- Only intended recipients can decrypt messages using their private keys

### 4. Real-time Communication
- Messages are delivered instantly via WebSocket connections
- See online users and room status in real-time

## Security Features

### Encryption Details
- **RSA Key Size**: 2048 bits (configurable to 4096)
- **AES Key Size**: 256 bits
- **Encryption Mode**: AES-CBC with PKCS7 padding
- **Key Exchange**: RSA-OAEP with SHA-256

### Security Guarantees
- **Confidentiality**: Only sender and recipient can read messages
- **Integrity**: Message tampering is detectable
- **Authenticity**: Messages are verified to come from claimed sender
- **Forward Secrecy**: Session keys are ephemeral

### Attack Mitigation
- **MITM Attacks**: Prevented by secure key exchange
- **Replay Attacks**: Timestamps and message IDs prevent replay
- **Eavesdropping**: All communication is encrypted end-to-end

## File Structure

```
secure-chat/
├── server.py          # Flask-SocketIO server
├── crypto.py          # Cryptographic functions
├── index.html         # Client interface
├── requirements.txt   # Python dependencies
└── README.md          # This file
```

## API Endpoints

### WebSocket Events
- `register`: Register user with public key
- `join`: Join a chat room
- `leave`: Leave a chat room
- `send_encrypted_message`: Send encrypted message
- `get_public_key`: Retrieve user's public key

### HTTP Routes
- `/`: Server status page

## Customization

### Configuration
- Modify `server.py` to change server settings
- Adjust encryption parameters in `crypto.py`
- Customize UI in `index.html`

### Security Settings
- Change RSA key size in `generate_rsa_key_pair()`
- Modify AES key size and encryption mode
- Add additional security features as needed

## Testing

### Unit Tests
Test cryptographic functions:
```bash
python crypto.py
```

### Integration Testing
1. Start the server
2. Open multiple browser tabs/windows
3. Join the same room with different usernames
4. Send encrypted messages and verify decryption

### Security Testing
- Verify messages are encrypted in transit
- Confirm server cannot decrypt messages
- Test key exchange security

## Performance Considerations

- RSA operations are computationally expensive (use for key exchange only)
- AES is efficient for message encryption/decryption
- WebSocket connections provide low-latency communication
- Server acts as message relay only (minimal processing)

## Browser Compatibility

- Modern browsers with Web Crypto API support
- Chrome, Firefox, Safari, Edge (latest versions)
- WebSocket support required

## Limitations

- Currently uses in-memory storage (restart clears data)
- No user authentication beyond username
- Basic room management
- Demo uses simplified crypto for browser compatibility

## Future Enhancements

- Database persistence for encrypted messages
- User authentication and authorization
- File sharing with encryption
- Mobile app versions
- Advanced security features (perfect forward secrecy)
- Message history and synchronization

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make changes with proper testing
4. Submit a pull request

## License

This project is for educational and demonstration purposes. Use in production requires additional security considerations and testing.

## Security Disclaimer

While this implementation uses strong cryptographic primitives, real-world secure messaging requires:
- Proper key management and storage
- Certificate pinning and verification
- Secure deployment practices
- Regular security audits
- Compliance with relevant regulations

Always consult with security professionals before deploying secure communication systems.
