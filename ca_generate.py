#!/usr/bin/env python3
"""
Generate a simple root CA and N device certificates (PEM key + PEM cert).
Uses PyOpenSSL (OpenSSL.crypto). No organization / university fields included.
"""

import os
import random
from OpenSSL import crypto

OUTPUT_DIR = "certs"
NUM_DEVICES = 2
CA_COMMON_NAME = "AcmeSec Root CA"

os.makedirs(OUTPUT_DIR, exist_ok=True)

def create_key():
    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, 2048)
    return key

def create_cert(subject_info, pubkey, issuer_key, issuer_cert, serial, days_valid=365*5, is_ca=False):
    cert = crypto.X509()
    cert.set_version(2)
    cert.set_serial_number(serial)

    subj = cert.get_subject()
    subj.C = subject_info.get("C", "US")
    subj.ST = subject_info.get("ST", "State")
    subj.L = subject_info.get("L", "City")
    subj.O = subject_info.get("O", "AcmeSec")
    subj.OU = subject_info.get("OU", "Devices")
    subj.CN = subject_info.get("CN", "device")

    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(days_valid * 24 * 60 * 60)

    cert.set_pubkey(pubkey)

    if issuer_cert is None:
        # self-signed (CA)
        cert.set_issuer(cert.get_subject())
    else:
        cert.set_issuer(issuer_cert.get_subject())

    # Extensions
    if is_ca:
        cert.add_extensions([
            crypto.X509Extension(b"basicConstraints", True, b"CA:TRUE, pathlen:1"),
            crypto.X509Extension(b"keyUsage", True, b"keyCertSign, cRLSign"),
        ])
    else:
        cert.add_extensions([
            crypto.X509Extension(b"basicConstraints", False, b"CA:FALSE"),
            crypto.X509Extension(b"keyUsage", True, b"digitalSignature, keyEncipherment"),
            crypto.X509Extension(b"extendedKeyUsage", False, b"clientAuth, serverAuth"),
        ])

    cert.sign(issuer_key if issuer_key is not None else pubkey, "sha256")
    return cert

def save_key_and_cert(key, cert, prefix):
    key_path = os.path.join(OUTPUT_DIR, f"{prefix}.key")
    cert_path = os.path.join(OUTPUT_DIR, f"{prefix}.crt")
    with open(key_path, "wb") as f:
        f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, key))
    with open(cert_path, "wb") as f:
        f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
    print(f"Saved: {key_path}, {cert_path}")

def main():
    # Create CA
    ca_key = create_key()
    ca_info = {"C":"US","ST":"State","L":"City","O":"AcmeSec","OU":"Root","CN":CA_COMMON_NAME}
    ca_cert = create_cert(ca_info, ca_key, issuer_key=None, issuer_cert=None, serial=random.randint(10**5,10**9), is_ca=True)
    save_key_and_cert(ca_key, ca_cert, "AcmeSecRoot")

    # Create device certs
    for i in range(1, NUM_DEVICES+1):
        key = create_key()
        device_cn = f"AcmeSecDev{i}"
        dev_info = {"C":"US","ST":"State","L":"City","O":"AcmeSec","OU":"Devices","CN":device_cn}
        cert = create_cert(dev_info, key, issuer_key=ca_key, issuer_cert=ca_cert, serial=random.randint(10**5,10**9), is_ca=False)
        save_key_and_cert(key, cert, device_cn)

    print("Certificate generation completed. Keys saved in 'certs/' (do NOT commit *.key files).")

if __name__ == "__main__":
    main()
