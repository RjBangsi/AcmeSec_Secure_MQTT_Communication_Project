# 🛡️ AcmeSec Secure MQTT Communication Project

## Overview
This project demonstrates a **secure end-to-end communication framework** for IoT devices using the MQTT protocol.  
It integrates **modern cryptography**, **certificate-based authentication**, and **symmetric encryption**, forming a foundation for real microcontroller (MCU) deployment.  

Developed as an independent applied research initiative, it showcases practical skills in:
- Embedded cybersecurity  
- Cryptographic key management  
- Secure MQTT communication  
- Real-time device-to-device encryption  

---

## 🧩 Repository Structure

```
.
├── certs/                 # Generated here by ca_generate.py (keep *.key private!)
│   ├── AcmeSecRoot.crt
│   ├── AcmeSecRoot.key
│   ├── AcmeSecDev1.crt
│   ├── AcmeSecDev1.key
│   ├── AcmeSecDev2.crt
│   └── AcmeSecDev2.key
├── ca_generate.py         # Create root CA + device certs/keys
├── ca_publisher.py        # (Optional) Publish CA & device certs to MQTT (no private keys)
├── device1.py             # Device 1: ECDH+HKDF, AES-GCM, cert exchange+verify, secure send
├── device2.py             # Device 2: complementary peer
└── .gitignore             # Ignore sensitive files (*.key, *.p12, etc.)
```

---

## ⚙️ Technical Highlights

| Component | Functionality |
|------------|---------------|
| **CA System (`ca_generate.py`)** | Generates a Root CA and multiple device certificates. |
| **MQTT Certificate Publisher (`ca_publisher.py`)** | Publishes base64-encoded PEM certificates to an MQTT broker (excluding private keys). |
| **Device Protocol (`device1.py` & `device2.py`)** | Implements mutual authentication, ECDH key exchange, AES-GCM encryption, and certificate validation. |
| **Cryptographic Stack** | X25519 (ECDH) → HKDF (SHA-256) → AES-GCM (32-byte session key). |
| **Security Design** | Combines identity verification, modern cryptography, and encrypted MQTT payloads for confidentiality and authenticity. |

---

## 🧠 Key Concepts Demonstrated
- **End-to-End Encryption:** AES-GCM encryption ensures payload confidentiality beyond broker-level security.  
- **Mutual Authentication:** Devices validate certificates signed by the same Root CA.  
- **Ephemeral Key Exchange:** ECDH (X25519) generates new symmetric keys for every session.  
- **Integrity & Authenticity:** AES-GCM provides message integrity and tamper protection.  
- **Scalability:** Architecture suitable for both local testing and embedded IoT networks.  

---

## 🚀 How to Run (Desktop Prototype)

### 1️⃣ Install Dependencies
```bash
pip install pyOpenSSL cryptography paho-mqtt
```

### 2️⃣ Generate Certificates
```bash
python3 ca_generate.py
```

### 3️⃣ (Optional) Publish Certificates to MQTT
```bash
python3 ca_publisher.py
```

### 4️⃣ Run the Secure Exchange
Start **Device 2** first, then **Device 1**:
```bash
python3 device2.py
python3 device1.py
```

Each device will:
1. Exchange ephemeral public keys.  
2. Derive a 32-byte AES-GCM session key (via HKDF).  
3. Exchange and verify encrypted certificates.  
4. Send encrypted “Hello” messages securely over MQTT.

---

## 🔒 Example Workflow

```
Device1                     Broker                     Device2
   |---- pub: ECDH key  ---->|<---- pub: ECDH key  ----|
   |  derive shared secret (X25519 + HKDF)              |
   |---- enc(cert, AES-GCM) ---->|<---- enc(cert, AES-GCM) ----|
   |  validate peer cert (Root CA)                      |
   |---- secure message (AES-GCM) --------------------->|
```

---

## 💡 Next Step — Real MCU Deployment

This Python prototype is **hardware-ready**.  
The next phase focuses on **porting the same architecture to microcontrollers (MCUs)** such as:

- **ESP32 (ESP-IDF + mbedTLS)**  
- **STM32 (mbedTLS / wolfSSL)**  
- **Nordic nRF52 (Zephyr SDK)**  

### MCU Implementation Goals
- Use hardware crypto accelerators for **X25519**, **HKDF**, and **AES-GCM**.  
- Integrate MQTT over TLS with certificate-based authentication.  
- Store private keys securely (Flash encryption / ATECC608A / PSA storage).  
- Benchmark handshake latency, encryption throughput, and memory usage.  
- Replace JSON with **CBOR** or **MessagePack** for low-footprint encoding.  

This step transitions the prototype into a **production-grade embedded security layer** for IoT systems.

---

## 🔐 Security Notes
- All certificates and keys are generated locally—no external authority required.  
- Private keys (`*.key`) must **never** be committed or transmitted via MQTT.  
- Each session uses an ephemeral key → prevents data compromise if long-term keys leak.  
- Root CA supports revocation and regeneration for large device fleets.  

---

## 🧾 License
Open-source educational/research project under the **MIT License**.  
Freely reusable for professional or academic demonstrations.

---

## 👤 Author
**Junior Ronan**  
Embedded Systems & Security Developer  
💼 Focus areas: IoT Security • Embedded AI • Edge Computing • Cryptography
