# 🛡️ PhishGuard – Phishing Detection System

PhishGuard is a web app that checks whether a *website URL* or an *email message* looks like phishing. It gives each scan a *risk score from 0 to 100, a status (Safe, **Suspicious* or *High Risk*), and a list of reasons. Every scan is saved to a MySQL database, so you can review it later.

---

## 📌 Table of Contents

- [Features](#-features)
- [Demo](#-demo)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Environment Variables](#-environment-variables)
- [How It Works](#-how-it-works)
- [Documentation](#-documentation)
- [Running Tests](#-running-tests)
- [Deployment](#-deployment)
- [FAQ](#-faq)
- [Contributing](#-contributing)
- [Authors](#-authors)

---

## ✨ Features

- 🔗 *Website URL scanner* – checks a link for common phishing signs
- 📧 *Email scanner* – analyses pasted email text for scam wording and risky content
- 📊 *Risk score and status* – 0–100 score with Safe / Suspicious / High Risk
- 📝 *Clear reasons* – explains why a scan got its score
- 🗂️ *Scan history* – view, edit and delete past scans
- 📈 *Dashboard* – statistics about all your scans
- ⚙️ *Database settings page* – set up and test the MySQL connection from the browser
- ✅ *Input validation* – rejects empty, malformed or too-long input
- 🧪 *Unit tests* for both detectors

---

## 🎬 Demo

> Add screenshots here after running the project.

| Page | Screenshot |
|------|------------|
| Home | static/screenshots/home.png |
| Website scan | static/screenshots/website.png |
| Email scan | static/screenshots/email.png |
| Dashboard | static/screenshots/dashboard.png |

Example: ![Home Page](static/screenshots/home.png)

---

## 🧰 Tech Stack

| Part | Technology |
|------|-----------|
| Backend | Python 3, Flask |
| Database | MySQL (mysql-connector-python) |
| Frontend | HTML, CSS, JavaScript (Jinja2 templates) |
| Testing | Python unittest |

---

## 📁 Project Structure


PhishGuard/
├── app.py                   # Flask app and routes
├── database.py              # MySQL connection and queries
├── phishguard_db.sql        # Database and table setup
├── .env.example             # Sample environment settings
├── detector/
│   ├── url_detector.py      # URL scoring logic
│   ├── email_detector.py    # Email scoring logic
│   ├── test_url_detector.py
│   └── test_email_detector.py
├── templates/               # HTML pages
│   ├── index.html
│   ├── website.html
│   ├── email.html
│   ├── history.html
│   ├── dashboard.html
│   ├── edit_scan.html
│   └── database_settings.html
└── static/                  # CSS and JavaScript


---

## 🚀 Installation

### Prerequisites

- Python 3.9 or newer
- MySQL Server (running)
- Git

### Steps

*1. Clone the repository*

bash
git clone https://github.com/Kundankumar-007/Phishing-detection-system.git
cd Phishing-detection-system


*2. Create and activate a virtual environment*

bash
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate


*3. Install dependencies*

bash
pip install flask mysql-connector-python


*4. Create the database*

Run the SQL file in MySQL:

bash
mysql -u root -p < phishguard_db.sql


This creates the phishguard_db database and the scan_history table.

*5. Configure environment variables*

Copy .env.example to .env and enter your MySQL details (see below).

*6. Start the app*

bash
python app.py


Open *http://127.0.0.1:5000* in your browser.

---

## 🔐 Environment Variables

Create a .env file in the project root:

env
PHISHGUARD_DB_HOST=127.0.0.1
PHISHGUARD_DB_PORT=3306
PHISHGUARD_DB_USER=root
PHISHGUARD_DB_PASSWORD=your_password
PHISHGUARD_DB_NAME=phishguard_db


> ⚠️ Never upload your real .env file to GitHub. Keep it in .gitignore.
You can also change these settings later from the *Database Settings* page in the app.

---

## ⚙️ How It Works

1. You enter a URL or paste an email.
2. The detector adds points for each suspicious sign it finds.
3. The score is capped at 100 and turned into a status.
4. The result and reasons are shown and saved to the database.

### Risk levels

| Score | Status |
|-------|--------|
| 0 – 39 | ✅ Safe |
| 40 – 69 | ⚠️ Suspicious |
| 70 – 100 | 🚨 High Risk |

### What the URL scanner checks

- Missing HTTPS
- Very long URL or hostname
- IP address used instead of a domain name
- @ symbol in the URL
- Suspicious words in the hostname or path (for example login, verify)
- Many hyphens or many subdomains in the domain
- Punycode domains that can disguise characters
- Commonly abused domain endings (.tk, .xyz, .top, and similar)
- URL-shortening services (bit.ly, tinyurl.com, and similar)
- Domains that imitate well-known brands (Google, PayPal, Amazon, and similar)
- External redirect parameters
- Encoded characters and non-standard ports

### What the email scanner checks

- Suspicious phrases such as verify your account or account suspended
- Links inside the email
- Too many exclamation marks
- Urgent language such as act now or within 24 hours
- Requests for sensitive data such as OTP, CVV, PIN or card details

---

## 📖 Documentation

### Routes

| Route | Method | Description |
|-------|--------|-------------|
| / | GET | Home page |
| /website | GET, POST | Scan a website URL |
| /email | GET, POST | Scan email content |
| /history | GET | View all saved scans |
| /dashboard | GET | View scan statistics |
| /edit/<id> | GET, POST | Edit a saved scan |
| /delete/<id> | GET | Delete a saved scan |
| /database-settings | GET, POST | View, change and test the database connection |

### Database table: scan_history

| Column | Type | Description |
|--------|------|-------------|
| id | INT (auto increment) | Primary key |
| scan_type | VARCHAR(50) | Website or Email |
| input_data | TEXT | The URL or email text |
| score | INT | Risk score (0–100) |
| status | VARCHAR(50) | Safe / Suspicious / High Risk |
| reasons | TEXT | Reasons for the score |
| scan_date | TIMESTAMP | When the scan was done |

---

## 🧪 Running Tests

bash
python -m unittest discover -s detector


---

## 🌐 Deployment

The built-in server (debug=True) is for development only. For production:

1. Set debug=False in app.py.
2. Use a production server, for example:
   bash
   pip install gunicorn
   gunicorn app:app
   
   On Windows, use waitress:
   bash
   pip install waitress
   waitress-serve --port=5000 app:app
   
3. Use a hosted MySQL database and set the PHISHGUARD_DB_* variables on your hosting platform.
4. Serve the app over HTTPS.

---

## ❓ FAQ

*Is PhishGuard 100% accurate?*
No. It uses rule-based checks, so it can miss some phishing or flag safe content. Use it as a helper, not as the only protection.

*Does it open the website I enter?*
No. It only analyses the text of the URL and never visits the site.

*I see "Cannot reach the MySQL server".*
Start MySQL and check the host and port in .env or the Database Settings page.
*I see "scan_history table is missing".*
Run phishguard_db.sql on your MySQL server.

*Where are my scans stored?*
In the scan_history table of your MySQL database.

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository
2. Create a branch: git checkout -b feature/your-feature
3. Commit your changes: git commit -m "Add your feature"
4. Push the branch: git push origin feature/your-feature
5. Open a Pull Request

---

## 👤 Authors

- *Kundan Kumar* – [@Kundankumar-007](https://github.com/Kundankumar-007)

---

## 📄 License

This project is for educational purposes. LICENSE MIT 2026 KUNDAN KUMAR 
made for educational purposes.

