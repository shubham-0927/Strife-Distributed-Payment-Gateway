# 💳 Strife — Distributed Payment Gateway

A distributed payment gateway for **secure, reliable cross-bank transfers**. The system coordinates payments between multiple bank services and handles real-world concerns like retries, partial failures, and transaction traceability.

---

## 🚀 Overview

Strife acts as an intermediary between clients and bank services. It validates requests, routes them to the correct bank, and coordinates multi-step operations so that payments either complete fully or fail safely.

This project focuses on building a system that behaves correctly under real conditions such as network issues, retries, and partial success scenarios.

---

## 🎯 What This Project Does

* Routes payments across multiple banks
* Ensures safe execution of debit/credit operations
* Prevents duplicate charges during retries
* Maintains transaction history for auditing
* Handles failures with retry and rollback strategies

---

## 🏗️ System Architecture

```
Client
  │
  ▼
Payment Gateway (Coordinator)
  │
  ├──► Bank Service A (Debit)
  │
  └──► Bank Service B (Credit)
```

### Components

* **Payment Gateway** — Coordinates transactions and routing
* **Bank Services** — Maintain account state and execute operations
* **Admin Service** — Provides management utilities

---

## 🔄 Payment Flow

### Basic Flow

1. Client initiates payment
2. Gateway validates request
3. Gateway identifies involved banks
4. Debit from sender bank
5. Credit to receiver bank
6. Record transaction

### Failure Handling

* Retries on transient failures
* Refund/rollback on partial failure
* Idempotent processing to avoid duplication

---

## ⚙️ Features

* 🔐 Secure communication using TLS
* 🔁 Idempotent transaction handling
* 📦 Retry mechanism for failed requests
* 🧾 Transaction history tracking
* 🔗 Multi-bank user support
* ⚖️ Transaction coordination (2PC / compensating logic)

---

## 🛠️ Tech Stack

* Go
* gRPC
* Protocol Buffers
* TLS
* JWT

---

## ▶️ Running the Project

### Prerequisites

* Go (1.20+ recommended)
* protoc (Protocol Buffers compiler)
* Make (optional)

### 1. Clone Repository

```
git clone https://github.com/<your-username>/strife.git
cd strife
```

### 2. Generate gRPC Code

```
protoc --go_out=. --go-grpc_out=. proto/*.proto
```

### 3. Start Bank Servers
Ensure that you have **OpenSSL** installed, then manually generate the necessary certificates
```
go run bank/server.go --port=50051

go run bank/server.go --port=50052
```

### 4. Start Payment Gateway

```
go run gateway/server.go --port=50050
```

### 5. Run Client (example)

```
go run client/client.go
```

---

## 🧠 Design Notes

* The gateway coordinates multi-step transactions instead of directly forwarding requests
* Emphasis is placed on correctness and safe failure handling
* System is structured so retries do not cause duplicate effects

---

## 📈 Future Work

* Persistent storage for transactions
* Horizontal scaling of gateway
* Improved monitoring and tracing
* Enhanced recovery mechanisms

---

## 📌 License

For learning and experimentation purposes
