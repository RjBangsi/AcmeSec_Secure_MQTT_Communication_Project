#!/usr/bin/env python3
"""
Publish CA and device certificates (PEM) via MQTT as base64-encoded JSON.
This script does NOT publish private keys.
Adjust BROKER/PORT and topic prefixes as needed.
"""

import os
import base64
import json
import time
import paho.mqtt.client as mqtt

BROKER = "broker.example.local"     # <-- change to your broker host
PORT = 1883                         # non-TLS port (use 8883 for TLS)
USERNAME = None                     # optional
PASSWORD = None                     # optional
TOPIC_BASE = "acmesec/certs/"

CERT_DIR = "certs"

def b64_pem(path):
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")

def main():
    client = mqtt.Client()
    if USERNAME:
        client.username_pw_set(USERNAME, PASSWORD)
    client.connect(BROKER, PORT, 60)
    client.loop_start()
    time.sleep(0.2)

    # Publish root CA
    ca_path = os.path.join(CERT_DIR, "AcmeSecRoot.crt")
    if os.path.exists(ca_path):
        payload = {"type":"ca","filename":"AcmeSecRoot.crt","pem_b64":b64_pem(ca_path)}
        client.publish(TOPIC_BASE + "root", json.dumps(payload), qos=1, retain=True)
        print("Published CA certificate.")

    # Publish device certs (only .crt)
    for fname in os.listdir(CERT_DIR):
        if fname.endswith(".crt") and fname != "AcmeSecRoot.crt":
            payload = {"type":"device_cert","filename":fname,"pem_b64":b64_pem(os.path.join(CERT_DIR,fname))}
            topic = TOPIC_BASE + fname.replace(".crt","")
            client.publish(topic, json.dumps(payload), qos=1, retain=True)
            print(f"Published {fname} to {topic}")

    client.loop_stop()
    client.disconnect()
    print("Done.")

if __name__ == "__main__":
    main()
