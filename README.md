# Cybersecurity-in-Smart-Grids
A MATLAB/Simulink framework using lightweight Elliptic Curve Cryptography (ECC) to secure HMI-RTU communication. Protects against MITM &amp; False Data Injection attacks in real-time, ensuring confidentiality &amp; integrity for critical power infrastructure.

This repository contains the implementation for a research project focused on addressing critical cybersecurity vulnerabilities in modern Smart Grid SCADA (Supervisory Control and Data Acquisition) systems. The core vulnerability lies in the communication link between the Human-Machine Interface (HMI) and Remote Terminal Units (RTUs), which often lacks encryption and authentication.

This work proposes and simulates a lightweight Elliptic Curve Cryptography (ECC) based security layer to provide confidentiality, integrity, and authentication for real-time SCADA data exchange, without introducing significant latency that would disrupt grid operations.

### 🎯 Key Objectives
To design a lightweight cryptographic framework for HMI-to-RTU communication.

To implement secure key exchange using the Elliptic Curve Diffie-Hellman (ECDH) protocol.

To simulate and detect sophisticated cyber-attacks in real-time.

To validate the solution's performance against SCADA's strict timing constraints.

### ⚔️ Cyber-Attacks Mitigated
Man-in-the-Middle (MITM) Attacks: Interception and modification of control commands.

False Data Injection: Malicious alteration of sensor readings and setpoints.

Replay Attacks: Capturing and re-sending legitimate data packets.

Command Tampering: Unauthorized sending of control commands like TRIP_BREAKER.

### 🛡️ Key Features of the Framework
ECC-Based Cryptography: Uses smaller key sizes for efficiency, ideal for resource-constrained RTUs and IoT devices.

Multi-Layer Attack Detection: Implements a weighted verification system (signatures, integrity checks, timestamps) for robust security.

Real-Time Monitoring: Includes a security dashboard to visualize system status and attack events.

Power Grid Integration: Simulates a realistic power system model to validate impacts on grid operations.

Performance Analysis: Measures and optimizes encryption/decryption times and communication latency.

### 🛠️ Implementation & Simulation
The project is developed in MATLAB & Simulink, featuring:

ECC Cryptography Setup and Key Management

Power Grid Modeling and Power Flow Analysis

Automated MITM Attack Simulation Suite

Real-Time ECC Defense and Detection Mechanism

Comprehensive Results Analysis and Reporting
