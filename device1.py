#!/usr/bin/env python3
"""
Device 1: performs X25519 ECDH with Device 2 over MQTT, derives AES-GCM key,
exchanges encrypted PEM certificates, validates peer cert against root CA,
then sends an encrypted test message on a comm topic.

Adjust BROKER, topics, and cert paths.
"""

import os
import json
import time
import base64
import paho.mqtt.client as mqtt

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding

# Config
BROKER = "broker.example.local"
PORT = 1883
USERNAME = None
PASSWORD = None

CERT_DIR = "certs"
MY_CERT = os.path.join(CERT_DIR, "AcmeSecDev1.crt")
MY_KEY = os.path.join(CERT_DIR, "AcmeSecDev1.key")
CA_CERT = os.path.join(CERT_DIR, "AcmeSecRoot.crt")

TOPIC_EXCHANGE = "acmesec/handshake"
TOPIC_COMM = "acmesec/comm"

# Globals
peer_pub_bytes = None
shared_key = None
aesgcm = None

# Utilities
def hkdf_derive(shared_bytes: bytes) -> bytes:
    # derive 32-bytes key for AES-GCM
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"acmesec-ecdh")
    return hkdf.derive(shared_bytes)

def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes=b"") -> bytes:
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, aad)
    return nonce + ct

def aesgcm_decrypt(key: bytes, blob: bytes, aad: bytes=b"") -> bytes:
    aes = AESGCM(key)
    nonce = blob[:12]
    ct = blob[12:]
    return aes.decrypt(nonce, ct, aad)

def validate_cert_with_ca(peer_cert_pem: bytes, ca_pem: bytes) -> bool:
    try:
        peer = x509.load_pem_x509_certificate(peer_cert_pem)
        ca = x509.load_pem_x509_certificate(ca_pem)
        ca_pub = ca.public_key()
        # Verify signature (simple chain check)
        ca_pub.verify(peer.signature, peer.tbs_certificate_bytes, asym_padding.PKCS1v15(), peer.signature_hash_algorithm)
        # Additional checks could be: validity period, subject, key usage
        return True
    except Exception as e:
        print("Certificate validation error:", e)
        return False

# MQTT handlers
def on_connect(client, userdata, flags, rc):
    print("Connected to broker, rc=", rc)
    client.subscribe(TOPIC_EXCHANGE)
    client.subscribe(TOPIC_COMM)

def on_message(client, userdata, msg):
    global peer_pub_bytes, shared_key, aesgcm
    try:
        data = json.loads(msg.payload.decode())
    except Exception:
        print("Non-JSON on topic", msg.topic)
        return

    if msg.topic == TOPIC_EXCHANGE:
        if "peer_pub" in data:
            peer_pub_bytes = base64.b64decode(data["peer_pub"])
            print("Received peer public key bytes.")
        if "enc_cert" in data and shared_key is not None:
            enc = base64.b64decode(data["enc_cert"])
            peer_cert_pem = aesgcm_decrypt(shared_key, enc)
            print("Received encrypted peer cert; validating...")
            with open(CA_CERT,"rb") as f: ca_pem = f.read()
            ok = validate_cert_with_ca(peer_cert_pem, ca_pem)
            if ok:
                print("Peer certificate validated successfully.")
            else:
                print("Peer certificate validation FAILED.")

    elif msg.topic == TOPIC_COMM:
        if "enc_msg" in data and shared_key is not None:
            enc = base64.b64decode(data["enc_msg"])
            try:
                plain = aesgcm_decrypt(shared_key, enc)
                print("Received secure message:", plain.decode())
            except Exception as e:
                print("Failed to decrypt comm message:", e)

def main():
    global peer_pub_bytes, shared_key, aesgcm

    # Prepare MQTT
    client = mqtt.Client(client_id="AcmeSecDev1", protocol=mqtt.MQTTv311)
    if USERNAME:
        client.username_pw_set(USERNAME, PASSWORD)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(BROKER, PORT, 60)
    client.loop_start()
    time.sleep(0.5)

    # Create ephemeral X25519 key pair
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes()

    # Publish our ephemeral public key
    payload = {"who":"dev1", "peer_pub": base64.b64encode(pub).decode()}
    client.publish(TOPIC_EXCHANGE, json.dumps(payload), qos=1)
    print("Published our ephemeral public key.")

    # Wait for peer public key
    wait_start = time.time()
    while peer_pub_bytes is None and time.time() - wait_start < 20:
        time.sleep(0.1)

    if peer_pub_bytes is None:
        print("Timeout waiting for peer pub key.")
        client.loop_stop()
        client.disconnect()
        return

    # Compute shared secret and derive key
    peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared = priv.exchange(peer_pub)
    shared_key = hkdf_derive(shared)  # 32 bytes
    print("Derived shared AES-GCM key.")

    # Encrypt and send our certificate (PEM)
    with open(MY_CERT,"rb") as f: my_cert_pem = f.read()
    enc_cert = aesgcm_encrypt(shared_key, my_cert_pem)
    client.publish(TOPIC_EXCHANGE, json.dumps({"who":"dev1","enc_cert": base64.b64encode(enc_cert).decode()}), qos=1)
    print("Published encrypted certificate.")

    # Wait a bit for peer cert validation flow
    time.sleep(2)

    # Send an encrypted test message on COMM
    msg = b"Hello from Device 1"
    enc_msg = aesgcm_encrypt(shared_key, msg)
    client.publish(TOPIC_COMM, json.dumps({"who":"dev1","enc_msg": base64.b64encode(enc_msg).decode()}), qos=1)
    print("Sent encrypted comm message.")

    time.sleep(1)
    client.loop_stop()
    client.disconnect()

if __name__ == "__main__":
    main()
