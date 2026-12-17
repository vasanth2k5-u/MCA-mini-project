# PhishGuard — Phishing URL Detection (Intermediate Mini Project)

## Features
- User registration and login (passwords are securely hashed)
- URL analysis: threat intelligence (optional Google Safe Browsing), domain age (WHOIS), page behaviour, redirects/navigation, TLS certificate, URL structure
- Per-user detection history stored in MySQL
- Admin dashboard with user/scan counts and latest scans
- Downloadable PDF report for each scan
- Basic SSRF protections: rejects non-public IP destinations, credentials in URLs, non-HTTP(S) schemes and non-standard ports; manually validates redirect destinations

## 1. Requirements
- Python 3.10+
- MySQL Server 8+
- VS Code and Python extension

## 2. Create the database
Open MySQL Workbench or MySQL command line and run:

```sql
CREATE DATABASE phishing_detection CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

## 3. Configure the project
1. Open this folder in VS Code.
2. Create a virtual environment in the VS Code terminal:

   Windows:
   ```powershell
   py -m venv .venv
   .venv\Scripts\activate
   ```

   macOS/Linux:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install packages:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env`.
5. Edit `.env` and set your MySQL password in `DATABASE_URL`. Example:
   `mysql+pymysql://root:MyPassword@localhost/phishing_detection?charset=utf8mb4`
6. Change `SECRET_KEY` and `ADMIN_PASSWORD` to strong private values. Never publish `.env`.

## 4. Run
```bash
python app.py
```
Open http://127.0.0.1:5000

Register a normal user account. The admin account is seeded on first run using `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` from `.env`. Sign in with those credentials to access `/admin`. Change the seeded admin password before demonstrating the project.

## 5. Optional threat intelligence
Create/configure a Google Safe Browsing API key in Google Cloud and put it in `.env` as `GOOGLE_SAFE_BROWSING_API_KEY`. Restart the app. If not configured, this module reports `Unknown` and is not treated as a clean result.

## 6. Notes and limitations
- This is an educational prototype, not a production security product. A verdict is heuristic and cannot guarantee safety.
- WHOIS providers may rate-limit or omit registration dates. Some sites block automated requests or require JavaScript, so page checks can be incomplete.
- Only scan sites you are authorized to inspect. Do not use this public-facing as-is. Before deployment add CSRF protection, rate limiting, secure secret management, production server configuration, audit logging, and further SSRF/network egress controls.
- `debug=True` is for local development only. Turn it off in any deployment.
