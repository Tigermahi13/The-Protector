# The Protector - Web Security Header & Reflection Auditor

**The Protector** is a lightweight, defensive web security auditing tool built with Python(Flask) and HTML. It evaluates HTTP headers, checks parameter reflection and encoding behavior using harmless canary probes, and calculates an overall security posture score.


## Key Features
* **HTTP Security Header Audit:** Inspects 10 critical browser defense headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permission-Policy`, `COOP`, `CORP`, `COEP`, and `X-Permitted-Cross-Domain-Policies`).
* **Safe Reflection & Encoding Probes:** Tests GET query and POST form parameters with non-malicious canary strings across 10 contents (inline scripts, event handlers, attribute breakouts, tag closures, template expressions, etc.) to verify proper output encoding.
* **SSRF Protection** Blocks private, loopback, link-local, and reserved IP ranges before issuing outbound requests.
* **Security Score:** Generates a 0-100 score based on missing headers and unencoded parameter reflections.


## Tech Stack
* **Backend:** Python3, Flask, Requests, Gunicorn
* **Frontend:** HTML5, CSS3, Vanila JavaScript


## Local Setup

### 1. Linux (Kali / Debian / Ubuntu)  
```bash
git clone https://github.com/Tigermahi13/The-Protector.git
cd the-protector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
              ```
Open in browser http://127.0.0.1:5000


### 2. Android (Termux)
```bash
pkg update && pkg upgrade -y
pkg install git python -y
git clone https://github.com/Tigermahi13/The-Protector.git
cd the-protector
pip install -r requirements.txt
python app.py
             ```
Open in browser http://127.0.0.1:5000


### 3. Windows (PowerShell / CMD)
```bash
git clone https://github.com/Tigermahi13/The-Protector.git
cd the-protector
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
             ```
In CMD, activate using
```bash
.venv\Scripts\Activate.bat
                          ```
Open in browser http://127.0.0.1:5000


## License
This project is licensed under the MIT License. See the LICENSE file for details.

 
## Legal & Ethical Disclaimer
This tool is designed strictly for educational purposes and authorized defensive security assessments. Only scan domains and applications you own or have explicit written permission to test.

 
## Author
* **Name:** MD. MASHRAFEE MAHI (`@Tigermahi13`) || (`@mahisec_13`)
* **Description:** A passionate cybersecurity expert, Certified Digital Forensics & OSINT practioner and Blue Teamer.
* **Contact:** Instagram: [`https://www.instagram.com/mahisec_13`] 

