# VACA – Vulnerable Application Challenge Arena

\<p align="center">   \<strong>An Intentionally DAMN Vulnerable Thick-Client Executable Application for Security Testing & Research\</strong> \</p>

\<p align="center">   \<strong>THICK CLIENT SECURITY LAB\</strong>\<br>   .NET • C/C++ • Java • Windows Desktop Security \</p>

\<p align="center">   \<em>Explore. Analyze. Exploit. Learn.\</em> \</p>

---

## About VACA

**VACA (Vulnerable Application Challenge Arena)** is an intentionally vulnerable desktop application developed for cybersecurity professionals, penetration testers, security researchers, students, and application security enthusiasts.

The project provides a practical environment to understand and assess security weaknesses commonly found in **Windows thick-client applications**, including application logic, local APIs, authentication mechanisms, data storage, cryptography, binary integrity, and client-side security controls.

VACA is designed to support hands-on security testing, vulnerability research, reverse engineering, and application security training in a controlled lab environment.

The project currently includes **VACA VulBank**, a vulnerable banking-style desktop application containing deliberately introduced security weaknesses.

## Project Objectives

- Provide a practical environment for thick-client application security testing.
- Demonstrate real-world vulnerability scenarios in Windows desktop applications.
- Help security professionals practice reverse engineering and binary analysis.
- Understand local HTTP services and API security weaknesses.
- Explore insecure authentication, authorization, and session handling.
- Practice identifying insecure storage and cryptographic implementations.
- Support penetration testing and vulnerability assessment training.

## Application Overview

### VACA VulBank

VACA VulBank is a banking-themed vulnerable desktop application designed to simulate common security weaknesses found in thick-client software.

| Attribute        | Details                                       |
| ---------------- | --------------------------------------------- |
| Project          | VACA – Vulnerable Application Challenge Arena |
| Application      | VACA VulBank                                  |
| Version          | 1.1.0                                         |
| Platform         | Windows                                       |
| Architecture     | Win32 C Application                           |
| Application Type | Thick Client / Desktop Application            |
| Backend          | Embedded HTTP Server                          |
| Database         | SQLite                                        |
| Local API        | HTTP REST API                                 |
| Default Port     | 47823                                         |
| Dependencies     | Self-contained executable                     |
| Purpose          | Authorized security testing and training      |

## Key Features

- Windows desktop banking-style interface.
- Embedded local HTTP server.
- REST API endpoints for application operations.
- User authentication and account management.
- Account balance and transaction management.
- Account-to-account money transfers.
- Deposit and withdrawal functionality.
- Loan application and approval functionality.
- Transaction history and CSV export.
- Local database storage.
- Binary and memory analysis opportunities.

## Vulnerability Categories

VACA VulBank contains intentionally introduced vulnerabilities across multiple security domains.

| Category                       | Example Vulnerabilities                                             |
| ------------------------------ | ------------------------------------------------------------------- |
| Authentication & Authorization | Missing authentication, hardcoded credentials, privilege escalation |
| API Security                   | Unauthenticated REST endpoints, IDOR, insecure API functions        |
| Injection                      | SQL injection, CSV injection                                        |
| Network Security               | Insecure HTTP communication, exposed local services                 |
| Cryptography                   | Insecure certificate validation, plaintext secrets                  |
| Data Protection                | Sensitive information in database and process memory                |
| Binary Security                | DLL hijacking, unsigned binaries, missing CFG                       |
| Configuration Security         | Hardcoded API keys, insecure configuration                          |
| Business Logic                 | Unauthorized withdrawals, loan self-approval, race conditions       |
| Application Integrity          | Insecure file-based controls and binary trust weaknesses            |

**Note:** The detailed vulnerability inventory, severity classifications, locations, proof-of-concept steps, and evidence are documented separately.

## Documentation

| File                 | Description                                                 |
| -------------------- | ----------------------------------------------------------- |
| `VULNERABILITIES.md` | Detailed vulnerability report and exploitation walkthroughs |
| `report.html`        | Interactive HTML vulnerability report                       |
| `README.md`          | Project overview, setup, features, and usage                |
| `build.bat`          | Windows build script                                        |
| `docs/`              | Additional configuration files, samples, and references     |

## Getting Started

### Requirements

- Windows 7 / 10 / 11 (x64)
- VACA executable
- Administrator privileges only if required by your local environment
- Optional: Burp Suite Community/Professional
- Optional: Wireshark
- Optional: Process Monitor
- Optional: Ghidra, x64dbg, or other reverse-engineering tools
- Optional: `curl.exe` for API testing

### Installation

1. Download or clone this repository.
2. Extract the application files.
3. Navigate to the application directory.
4. Run the VACA VulBank executable.
5. Confirm that the application starts successfully.

```cmd
git clone <YOUR-REPOSITORY-URL>
cd VACA
```

### Running the Application

Launch the executable from Windows Explorer or Command Prompt.

```cmd
VACA.exe
```

The application starts its local HTTP service and displays a startup confirmation.

### Verify the Local API

The application uses a local HTTP service on port `47823`.

```cmd
curl http://127.0.0.1:47823/api/admin
```

The intentionally vulnerable application may return:

```json
{
  "status": "admin_panel",
  "message": "No authentication required"
}
```

This is an example of an intentionally insecure endpoint provided for training.

**Important:** Run the application only inside an isolated test environment.

## API Testing

The application exposes REST API endpoints for different banking operations.

| Endpoint                              | Method | Description                  |
| ------------------------------------- | ------ | ---------------------------- |
| `/api/balance?user_id=X`              | GET    | Retrieve account balance     |
| `/api/transfer?from=X&to=Y&amount=Z`  | GET    | Transfer funds               |
| `/api/transactions?user_id=X&filter=` | GET    | Retrieve transaction history |
| `/api/users/search?q=X`               | GET    | Search application users     |
| `/api/deposit?user_id=X&amount=Y`     | GET    | Deposit or withdraw funds    |
| `/api/loans/apply?user_id=X&amount=Y` | GET    | Apply for a loan             |
| `/api/loans?user_id=X`                | GET    | Retrieve loan information    |
| `/api/loans/approve?loan_id=X`        | GET    | Approve a loan               |

These endpoints intentionally demonstrate insecure API design and business logic. Refer to `VULNERABILITIES.md` for the complete testing details.

## Recommended Security Testing Tools

VACA can be used alongside common application security and reverse-engineering tools.

| Tool                 | Testing Purpose                   |
| -------------------- | --------------------------------- |
| Burp Suite           | HTTP interception and API testing |
| Wireshark            | Network traffic analysis          |
| Process Monitor      | Windows process and file activity |
| Process Explorer     | Process inspection                |
| Ghidra               | Static reverse engineering        |
| x64dbg               | Dynamic debugging                 |
| PE-bear              | Windows PE analysis               |
| Detect It Easy (DIE) | Binary identification             |
| Sysinternals Strings | Embedded string analysis          |
| SQLite Browser       | Database inspection               |
| HxD                  | Hex and memory analysis           |

## Learning Outcomes

By working with VACA, users can gain practical experience in:

- Windows thick-client penetration testing.
- Local API security assessment.
- Authentication and authorization testing.
- SQL injection and business logic testing.
- DLL hijacking and binary integrity analysis.
- Static and dynamic reverse engineering.
- Sensitive data discovery in memory and local storage.
- Cryptographic implementation assessment.
- Vulnerability documentation and proof-of-concept development.

## Build from Source

The current application can be rebuilt using the MinGW GCC toolchain.

### Prerequisites

- MSYS2
- MinGW-w64 GCC
- Windows SDK-compatible development environment

Install the compiler using MSYS2:

```bash
pacman -S mingw-w64-x86_64-gcc make
```

Refer to the build instructions and source files included in the repository for the complete compilation process.

## Responsible Use

VACA is intentionally designed with security vulnerabilities for educational and authorized testing purposes.

**You are responsible for how you use this application.**

- Use VACA only in an isolated laboratory or controlled testing environment.
- Do not expose its intentionally vulnerable services to public networks.
- Do not deploy the application on production systems.
- Do not use the application to access systems or data without authorization.
- Do not distribute modified versions as legitimate banking software.
- Use the application for education, research, and authorized security testing only.

The developer assumes no responsibility for damage, misuse, or unauthorized activities involving this software.

## License

VACA is distributed under the **VACA Educational Use License**.

Permitted use includes personal learning, academic education, cybersecurity research, and authorized security training, subject to the license terms.

Commercial use, unauthorized redistribution, and repackaging are restricted.

See [`LICENSE`](LICENSE) for the complete terms.

## Disclaimer

VACA is an intentionally vulnerable application. Its insecure implementation is deliberate and exists solely to demonstrate security weaknesses.

It is not a real banking application and must never be used to store genuine financial information, credentials, or sensitive personal data.

## Author

**Viraj Kishor Mota**

Cybersecurity | Application Security | Thick Client Security | VAPT

---

\<p align="center">
&#x20; \<strong>VACA – Vulnerable Application Challenge Arena\</strong>\<br>
&#x20; \<em>Built for hands-on thick-client security learning.\</em>
\</p>
