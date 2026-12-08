# 🛡️ LedgerGuard

**LedgerGuard** is a security-first vendor management system engineered to protect vendor bank account changes from unauthorized access, credential stuffing, and fraudulent transactions. Built during the **Crimeathon** defense track, it combines **AES-256-GCM encryption**, **manager approval workflows**, **suspicious login detection**, **automated IP blocking**, and **immutable audit logs** to secure sensitive banking operations.

---

## ✨ Key Features

* **🔐 Encrypted Banking Storage (AES-256-GCM):** Sensitive vendor financial details (account numbers, routing/IFSC codes) are encrypted at rest using authenticated encryption, ensuring confidentiality and tamper detection.
* **✅ Manager Approval Workflows:** High-risk actions—such as modifying vendor bank accounts or initiating bulk data exports—are placed in a pending queue and require explicit manager authorization before taking effect.
* **🚨 Suspicious Login Detection & IP Blocking:** Tracks authentication attempts in real time, flagging anomalous behavior and automatically blocking suspicious IP addresses.
* **🔑 API Access Governance:** Enforces IP allowlisting, server-issued API keys, and mandatory 30-day key rotation policies to mitigate credential leakage.
* **📜 Immutable Audit Logging:** Records every login attempt, configuration change, approval decision, and export request with timestamps and source metadata for forensic investigation.

---

## 🏗️ Security Architecture

LedgerGuard implements a defense-in-depth architecture across the application, database, and network access layers:

1. **Data Protection Layer:**
   * Vendor bank account payloads are encrypted prior to database insertion using **AES-256-GCM**.
   * Unique nonces/IVs and authentication tags ensure that any unauthorized modification to `ledgerguard.db` is immediately detected upon decryption.
2. **Access Control & Policy Enforcement:**
   * **Role Separation:** Standard operators can submit vendor updates, while only privileged manager roles can approve state transitions.
   * **Network Perimeter:** Requests from blocked IPs or outside approved CIDR ranges are rejected at the middleware layer before reaching business logic.
3. **Monitoring & Incident Response:**
   * Failed authentication thresholds trigger automated IP locks.
   * All state-mutating endpoints write structured entries to the audit log table, enabling rapid root-cause analysis during security audits.

---

## 🛠️ Tech Stack

* **Backend:** Python (Flask), SQLite (`ledgerguard.db`)
* **Security & Cryptography:** AES-256-GCM (`cryptography`), Role-Based Access Control (RBAC), IP Allowlisting/Blocking Middleware
* **Frontend:** HTML5, CSS3, Vanilla JavaScript

---

## 📂 Repository Structure

    LedgerGuard/
    ├── app.py              # Core Python web server, routing, and security middleware
    ├── ledgerguard.db      # SQLite database storing users, vendors, approvals, and audit logs
    ├── templates/          # HTML frontend views (dashboards, login, approval queues)
    ├── static/             # CSS stylesheets, client-side JS, and UI assets
    ├── README.txt          # Plain-text project overview
    └── README.md           # Project documentation

---

## 🚀 Setup & Installation

### Prerequisites
* **Python 3.9+**
* **Git**
* **pip** (Python package manager)

### 1. Clone the Repository

    git clone https://github.com/mdeva9950-rgb/LedgerGuard.git
    cd LedgerGuard

### 2. Create and Activate a Virtual Environment

    python -m venv venv

    # On Linux / macOS:
    source venv/bin/activate

    # On Windows (Command Prompt):
    venv\Scripts\activate

    # On Windows (PowerShell):
    .\venv\Scripts\Activate.ps1

### 3. Install Dependencies

    pip install flask cryptography

*(If a `requirements.txt` file is present in your local directory, run `pip install -r requirements.txt` instead.)*

### 4. Configure Environment Variables
Generate a strong session secret and a 32-byte (256-bit) master encryption key before starting the application:

    # On Linux / macOS:
    export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    export LEDGERGUARD_MASTER_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

    # On Windows (PowerShell):
    $env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
    $env:LEDGERGUARD_MASTER_KEY = python -c "import secrets; print(secrets.token_hex(32))"

### 5. Run the Application

    python app.py

Once the server starts, open your browser and navigate to: `http://127.0.0.1:5000`

---

## 🧪 Usage & Testing Workflows

1. **Operator Workflow:** Log in with an operator account and submit a bank account change request for an existing vendor. Verify that the status remains **Pending** until reviewed.
2. **Manager Approval Workflow:** Log in with a manager account, inspect the pending approval queue, and approve or reject the bank account update.
3. **Intrusion & IP Block Testing:** Trigger repeated failed login attempts from a test client to verify suspicious login flagging and automatic IP blocking.
4. **Audit Verification:** Review the audit log view to confirm all login attempts, approvals, and export events are recorded with source IPs and timestamps.

---

## 🏆 Competition Context

Developed as a defense-track prototype for **Crimeathon (November 2026)** in response to a simulated vendor-compromise scenario involving anomalous API exports and unauthorized payout redirection.

---

## 👤 Author

* **Devandira Prasad M** ([@mdeva9950-rgb](https://github.com/mdeva9950-rgb))
