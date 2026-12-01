# PhishGuard: Real-Time Phishing URL Detection Using Machine Learning and Multi-Layer URL Analysis

PhishGuard is a locally running web application. It analyzes a submitted URL with several independent detection layers, classifies it as **PHISHING**, **SUSPICIOUS**, **UNKNOWN** or **LEGITIMATE**, and explains why. Every result comes from real analysis: trained scikit-learn models, live DNS/RDAP/TLS lookups and threat-intelligence feeds. Results are stored in MySQL.

```
React (Vite) dashboard  ──Axios/JWT──►  FastAPI backend  ──SQLAlchemy──►  MySQL
                                          │
                      ┌───────────────────┼─────────────────────────────┐
                      ▼                   ▼                             ▼
           URL validation + SSRF   Detection layers (parallel)    ML registry (joblib)
           guard, normalization    lexical · DNS · RDAP · TLS     RF · DT · LR · SVM
                                   HTTP · threat intelligence     + char n-gram, OOD
                                              └──── decision engine + explanation ────┘
```

---

## 1. Features

| Area | What is implemented |
|---|---|
| Authentication | Registration, login, logout (server-side JWT revocation), change password. Passwords hashed with bcrypt. Login and registration are rate-limited. |
| Real-time scanning | `POST /api/scan` validates the URL, creates a `PENDING` scan and returns its ID. A FastAPI background task runs the layers (`RUNNING`), stores every result and sets `COMPLETED` or `FAILED` with real timestamps and duration. The UI polls the scan status; it shows no invented progress percentage. |
| Lexical features | 33 features: lengths, counts, ratios, IP host, HTTPS, `@`, keywords, brand-outside-domain, shorteners, suspicious TLDs, punycode, percent-encoding, suspicious patterns, and URL/host/path entropy. One module ([backend/app/detection/features.py](backend/app/detection/features.py)) serves both training and inference, with a versioned schema. |
| DNS | A, AAAA, CNAME, MX and NS records via dnspython. NXDOMAIN, no-records and resolver failures are reported as distinct statuses. |
| RDAP | Registry looked up through the IANA bootstrap file. Reports registration date, domain age, expiry and registrar. If the registry does not publish a creation date, the age is shown as "not published". |
| HTTPS / certificate | TLS handshake to the validated IP (with SNI). Records validity, issuer, subject, SANs, certificate age, expiry and whether it is self-signed. |
| HTTP inspection | SSRF-safe GET with manual redirect validation, IP pinning and a size limit. HTML is scanned as text (title, password fields, external form targets, meta refresh). Scripts are never executed. |
| Threat intelligence | Google Safe Browsing v4 (API key), PhishTank `checkurl`, and the OpenPhish community feed (cached locally). Each source reports `match`, `no_match`, `unavailable`, `not_configured`, `disabled` or `error`. |
| Machine learning | Random Forest, Decision Tree, Logistic Regression and SVM. Includes domain-grouped cross-validation, a domain-separated hold-out test, model versioning, activation and joblib serialization. |
| Explainability | Per-URL sampled Shapley attributions, layer-by-layer results, the decision rule that fired, warnings, and a confidence disclaimer. Globally: native and permutation importance plus a deletion-fidelity test. |
| Unseen-URL handling | Uncertainty band, ensemble disagreement (four models plus a character n-gram model), and Isolation-Forest / feature-range out-of-distribution detection. These lead to SUSPICIOUS or UNKNOWN instead of a forced verdict. |
| Research evaluation | Model comparison (accuracy, precision, recall, F1, ROC-AUC, FPR, FNR, confusion matrices). Compares random vs domain-separated splits, runs an external-dataset (later, different-source) evaluation, a risk-coverage analysis, explainability metrics and an offline multi-layer experiment. |
| Datasets | CSV upload with flexible column and label mapping. Validates URLs, labels, missing values, duplicates, conflicting labels and class balance. |
| Reports | Per-scan PDF (ReportLab) and JSON, plus a CSV export of scan history (with filters). |
| Dashboard | Totals, classification distribution, detection trends, recent scans and model performance, all loaded from the API. |
| Security | SSRF protection: only http/https; blocks private, loopback, link-local, reserved, CGNAT and multicast addresses, metadata endpoints and IPs written in odd numeric forms. Validates every DNS answer and pins the connection to the checked IP (defeats DNS rebinding). Every redirect is re-validated and redirect counts are capped. Also: timeouts and size limits, per-user scan rate limiting, per-user scan isolation (404 for other users' scans), audit logs, security headers, and API keys only in environment variables. |
| Testing | 113 pytest tests. External services are mocked, so the tests make no requests to real or malicious sites. |

---

## 2. Technology stack

- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic 2, PyMySQL, scikit-learn 1.5, pandas, NumPy, joblib, HTTPX, dnspython, tldextract (offline Public Suffix List snapshot), cryptography, PyJWT, bcrypt, ReportLab, pytest
- **Database:** MySQL 8 (developed and verified with MySQL 8.4.3)
- **Frontend:** React 18 + Vite 5 (JavaScript), React Router, Axios, Recharts, Lucide React, plain CSS

---

## 3. Project structure

```
project-capstone/
├── README.md
├── backend/
│   ├── requirements.txt          .env.example        alembic.ini    pytest.ini
│   ├── alembic/versions/0001_initial_schema.py      # database migration
│   ├── app/
│   │   ├── main.py               # FastAPI app, CORS, routers
│   │   ├── config.py             # all settings (env vars)
│   │   ├── database.py  models.py  schemas.py  reports.py (PDF)
│   │   ├── core/                 # security.py (bcrypt, JWT), rate_limit.py
│   │   ├── api/                  # auth, scans, analytics, datasets, models_api, reports, health
│   │   ├── detection/            # url_validation (SSRF), features, dns_analysis, rdap,
│   │   │                         # network (TLS + HTTP), threat_intel, decision, pipeline
│   │   └── ml/                   # dataset_validation, training, registry
│   ├── scripts/                  # train_models.py, evaluate_multilayer.py
│   └── tests/                    # pytest suite
├── frontend/
│   ├── package.json  vite.config.js  .env.example  index.html
│   └── src/
│       ├── api/client.js         # centralized Axios service
│       ├── context/AuthContext.jsx
│       ├── components/           # Layout, ScanDetail, ui (badges, states, tooltip)
│       ├── pages/                # Login, Register, Dashboard, Scanner, ScanResult, History,
│       │                         # Research, Datasets, Models, Reports, Profile
│       └── styles.css
└── datasets/raw/                 # downloaded public datasets (not committed)
```

---

## 4. Installation (Windows, step by step)

Prerequisites: **Python 3.11+** (3.12 recommended), **Node.js 18+**, **MySQL 8**. Laptop-friendly defaults: about 1.5 GB RAM during training.

### 4.1 MySQL setup

Option A: install the MySQL Community Server (MySQL Installer) normally.

Option B: run a portable MySQL with no admin rights and no Windows service. This is how this project was verified.

```powershell
# 1. Download the ZIP "Windows (x86, 64-bit), ZIP Archive" for MySQL 8.4 from
#    https://dev.mysql.com/downloads/mysql/  and extract it, e.g. to C:\Users\<you>\mysql-portable\
# 2. Create C:\Users\<you>\mysql-portable\my.ini with:
#      [mysqld]
#      basedir=C:/Users/<you>/mysql-portable/mysql-8.4.3-winx64
#      datadir=C:/Users/<you>/mysql-portable/data
#      port=3306
#      bind-address=127.0.0.1
#      character-set-server=utf8mb4
#      innodb_buffer_pool_size=128M
#      performance_schema=OFF
# 3. Initialise once, then start the server (keep this window open):
C:\Users\<you>\mysql-portable\mysql-8.4.3-winx64\bin\mysqld.exe --defaults-file=C:/Users/<you>/mysql-portable/my.ini --initialize-insecure --console
C:\Users\<you>\mysql-portable\mysql-8.4.3-winx64\bin\mysqld.exe --defaults-file=C:/Users/<you>/mysql-portable/my.ini --console
```

Create the database and an application user. Choose your own passwords:

```powershell
C:\Users\<you>\mysql-portable\mysql-8.4.3-winx64\bin\mysql.exe -uroot -h127.0.0.1
```
```sql
CREATE DATABASE phishguard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'phishguard'@'127.0.0.1' IDENTIFIED BY 'choose-a-password';
CREATE USER 'phishguard'@'localhost' IDENTIFIED BY 'choose-a-password';
GRANT ALL PRIVILEGES ON phishguard.* TO 'phishguard'@'127.0.0.1';
GRANT ALL PRIVILEGES ON phishguard.* TO 'phishguard'@'localhost';
ALTER USER 'root'@'localhost' IDENTIFIED BY 'choose-a-root-password';
FLUSH PRIVILEGES;
```

### 4.2 Backend

```powershell
cd backend
py -3.12 -m venv .venv            # or: python -m venv .venv  (Python 3.11+)
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env             # then edit DATABASE_URL and JWT_SECRET_KEY
alembic upgrade head               # creates all tables in MySQL
```

Generate a JWT secret with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.

### 4.3 Environment configuration

All settings live in `backend/.env` (template: [backend/.env.example](backend/.env.example)). The most important ones:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `mysql+pymysql://phishguard:<password>@127.0.0.1:3306/phishguard?charset=utf8mb4` |
| `JWT_SECRET_KEY` | Long random secret used to sign login tokens |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional. Without it, the source is shown as `not_configured` |
| `PHISHTANK_ENABLED`, `PHISHTANK_APP_KEY` | PhishTank lookups (key optional) |
| `OPENPHISH_ENABLED`, `OPENPHISH_FEED_URL` | OpenPhish community feed |
| `ENABLE_HTTP_INSPECTION`, `ENABLE_TLS_ANALYSIS`, `ENABLE_RDAP`, `ENABLE_DNS` | Turn individual active layers on or off |
| `STRIP_QUERY_IN_STORAGE` | Store URLs without query strings (privacy) |
| `RISK_*`, `ML_*`, `WEIGHT_*`, `UNCERTAINTY_DISAGREEMENT_THRESHOLD` | Decision policy |

Frontend: `frontend/.env` contains `VITE_API_BASE_URL=http://localhost:8000`.

---

## 5. Datasets

The application never ships or generates training data. Download public, labelled datasets yourself, check their licences, and cite them.

| Dataset | Source | Size | Columns / labels |
|---|---|---|---|
| **Web page phishing detection** (Hannousse & Yahiouche, 2021) | Mendeley Data, DOI [10.17632/c2gw7fy2j4.3](https://data.mendeley.com/datasets/c2gw7fy2j4/3): file `dataset_B_05_2020.csv` | 11,430 URLs, balanced, collected May 2020 | `url`, `status` = `phishing` / `legitimate` |
| **PhiUSIIL Phishing URL Dataset** (Prasad & Chandra, 2024) | UCI ML Repository #967: https://archive.ics.uci.edu/dataset/967 | 235,795 URLs | `URL`, `label`, where **0 = phishing, 1 = legitimate** |

Download them into `datasets/raw/` (for example with a browser, or):

```powershell
mkdir datasets\raw\mendeley, datasets\raw\phiusiil
curl.exe -L -o datasets\raw\mendeley\dataset_B_05_2020.csv "https://data.mendeley.com/public-files/datasets/c2gw7fy2j4/files/575316f4-ee1d-453e-a04f-7b950915b61b/file_downloaded"
curl.exe -L -o datasets\raw\phiusiil\phiusiil.zip "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
tar -xf datasets\raw\phiusiil\phiusiil.zip -C datasets\raw\phiusiil
```

**Known dataset biases (important for interpreting results):**
- In PhiUSIIL, *every* legitimate URL is an `https://www.` homepage with no path, while phishing URLs vary. A model trained only on PhiUSIIL learns "has a path means phishing". This project therefore trains on the Mendeley dataset and uses PhiUSIIL only as an **external evaluation set**.
- In the Mendeley data, legitimate URLs rarely have subdomains other than `www`. Legitimate sites with language or service subdomains (e.g. `en.wikipedia.org`) can receive higher phishing scores. The uncertainty mechanism usually turns these into UNKNOWN rather than PHISHING.

### Dataset upload and validation

In the web UI, open **Datasets**, choose a CSV file, and enter a name. Optionally set:
- the URL and label columns (auto-detected from names such as `url` / `label` / `status`);
- for numeric labels, the value that means *phishing*. Numeric 0/1 labels are rejected without an explicit mapping, because datasets disagree on which value means what.

Validation reports rows read, missing values, invalid URLs, unrecognized labels, duplicates (scheme- and trailing-slash-insensitive), conflicting labels (removed entirely), the label distribution and the label mapping. A dataset needs at least 50 unique URLs per class to be usable.

Recognized text labels: phishing = `phishing, phish, malicious, bad, fraud, scam, spam, defacement, malware, suspicious, unsafe, attack`; legitimate = `legitimate, legit, benign, good, safe, clean, normal, trusted`.

---

## 6. Model training

**Through the web UI:** open **Models**, pick the training dataset (optionally an external test dataset), and click *Start training*. The run executes in the background and its log streams into the page. When it finishes, the model with the best cross-validated F1 becomes active automatically. You can activate any other version manually.

**From the command line** (from `backend/`, with the venv active):

```powershell
# train on Mendeley, evaluate externally on PhiUSIIL (0 = phishing, 1 = legitimate)
python -m scripts.train_models --csv ..\datasets\raw\mendeley\dataset_B_05_2020.csv --name "Mendeley 2020" --url-column url --label-column status `
  --external-csv ..\datasets\raw\phiusiil\PhiUSIIL_Phishing_URL_Dataset.csv --external-name "PhiUSIIL" `
  --external-url-column URL --external-label-column label --external-phishing-value 0 --external-legitimate-value 1

# or train on a dataset already uploaded through the UI
python -m scripts.train_models --dataset-id 1 --external-dataset-id 3
```

Training on the Mendeley dataset takes about 4 to 6 minutes on a laptop. Most of that time is the RBF-SVM. Above 15,000 training rows the SVM switches automatically to a calibrated linear SVM to keep memory and time reasonable.

**Offline multi-layer experiment** (after training; runs the full pipeline on labelled test URLs):

```powershell
python -m scripts.evaluate_multilayer --sample 200          # passive layers only (DNS, RDAP, threat intel, lexical, ML)
python -m scripts.evaluate_multilayer --sample 200 --active # also TLS + HTTP (contacts the listed sites)
```

### Research methodology

1. **Leakage control:** exact and normalized duplicate URLs are removed, and URLs with conflicting labels are dropped. The hold-out split is a `StratifiedGroupKFold` grouped by **registered domain** (eTLD+1), so no site appears in both training and test data.
2. **Model selection** uses mean F1 from domain-grouped cross-validation on the training portion only. The test set is never used to choose a model.
3. **Comparison protocols:** a conventional random URL split is evaluated alongside the domain split to show how optimistic leakage-prone evaluation is. An **external dataset** (PhiUSIIL, collected years later from different sources) is evaluated using only domains absent from the training data.
4. **Unseen URLs (Contribution 3):** a URL is *uncertain* if
   - the active model's score lies in (0.30, 0.70), or
   - the standard deviation of scores across the four models plus a character 3-5-gram model is ≥ 0.20, or
   - it is out-of-distribution: Isolation-Forest score below the 1st percentile of training scores, or at least 3 features outside the training 0.1-99.9 percentile range.

   Uncertain URLs are not forced into PHISHING or LEGITIMATE. The disagreement threshold was chosen on an internal validation split of the *training* data. The evaluation reports coverage, accuracy on confident decisions, the share of errors routed to abstention, and a full risk-coverage sweep.
5. **Explainability (Contribution 2):** per-URL sampled Shapley values relative to a training-median baseline (they sum exactly to the score difference). Globally: native and permutation importance, top-10 agreement between models, and a deletion-fidelity test (removing the top-3 attributed features vs 3 random features).
6. **Multi-layer (Contribution 1):** each layer is stored separately. The configurable decision strategy is documented in [backend/app/detection/decision.py](backend/app/detection/decision.py):
   - A confirmed threat-intelligence match gives PHISHING.
   - Otherwise, risk = 0.6 × ML score + 0.4 × weighted heuristic score of the available layers.
   - LEGITIMATE requires low risk, a confident model, a host that resolves in DNS, and no strong layer warning.
   - Unavailable layers never count as "clean".

### Measured results (verification run, training run #1)

Produced by the application itself on 2026-11-30: training on the Mendeley dataset through `POST /api/models/train`, with PhiUSIIL as the external dataset. Your numbers will match if you use the same data and `RANDOM_STATE=42`. The Research Evaluation page shows the stored values.

**Domain-separated hold-out test** (2,618 URLs; no registered domain shared with the 8,698 training URLs):

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | CV F1 (3-fold, mean ± sd) |
|---|---|---|---|---|---|---|---|---|
| Random Forest | 87.9% | 85.4% | 90.6% | 0.879 | 0.946 | 14.6% | 9.4% | 0.851 ± 0.024 |
| Decision Tree | 79.9% | 81.1% | 76.3% | 0.787 | 0.874 | 16.8% | 23.7% | 0.794 ± 0.028 |
| Logistic Regression | 82.5% | 80.0% | 85.3% | 0.825 | 0.916 | 20.2% | 14.7% | 0.812 ± 0.042 |
| **SVM (RBF), active** | 87.8% | 86.3% | 88.9% | 0.876 | 0.949 | 13.3% | 11.1% | **0.853 ± 0.036** |

The SVM was selected by cross-validated F1. Random Forest has a marginally higher hold-out F1, which the selection procedure deliberately does not look at.

**Effect of the evaluation protocol (F1):**

| Model | Random URL split | Domain-separated | External PhiUSIIL (20,000 URLs, unseen domains) |
|---|---|---|---|
| Random Forest | 0.906 | 0.879 | 0.703 (AUC 0.803) |
| Decision Tree | 0.860 | 0.787 | 0.588 |
| Logistic Regression | 0.826 | 0.825 | 0.626 (AUC 0.914) |
| SVM | 0.891 | 0.876 | 0.683 (AUC 0.897) |

The random split shares 502 domains between train and test and inflates scores. On the external dataset, recall drops sharply (FNR 43-54%) while FPR stays low (0.5-17%). This is distribution shift: different collection period and sources, and PhiUSIIL's homepage-only legitimate URLs.

**Unseen URLs: abstention (SVM)**

| Test set | Accuracy without abstention | Coverage | Accuracy on confident verdicts | Errors routed to SUSPICIOUS/UNKNOWN | Phishing missed (without → with abstention) |
|---|---|---|---|---|---|
| Domain-separated test | 87.8% | 67.0% | 97.0% | 268 / 320 (83.8%) | 141 → 42 |
| External PhiUSIIL | 82.0% | 75.7% | 84.1% | 1,183 / 3,590 (33.0%) | 3,403 → 2,402 |

The mechanism transfers only partly to a different data source. Many external errors are confident errors.

**Explainability (SVM, 150 test URLs):** removing the top-3 Shapley-attributed features lowers the model's confidence by 0.662 on average, versus 0.045 for 3 random features. The top-3 drop is larger for 99.3% of URLs. Top-10 permutation-importance agreement between models (Jaccard) is 0.25 to 0.43, so different models rely on partly different features.

**Offline multi-layer experiment** (200 stratified test URLs, passive layers only):

| Configuration | Coverage | Accuracy | F1 | FPR | FNR |
|---|---|---|---|---|---|
| ML only | 100% | 91.0% | 0.910 | 11.7% | 6.2% |
| ML with abstention | 70.5% | 98.6% | 0.985 | 0.0% | 3.0% |
| Multi-layer, strict (abstain on SUSPICIOUS/UNKNOWN) | 64.5% | 99.2% | 0.992 | 0.0% | 1.5% |
| Multi-layer, binary (SUSPICIOUS = phishing) | 100% | 92.0% | 0.917 | 6.8% | 9.3% |

DNS answered for 97.5% of URLs, RDAP for 83.5%, and threat intelligence for 100%. With n = 200 the differences between the multi-layer and ML-only configurations are within sampling noise. The data is historical, which biases the DNS/RDAP layers (see Limitations). **These results do not show that multi-layer detection improves accuracy.**

---

## 7. Running the application

Terminal 1 (MySQL, if you use the portable setup):
```powershell
C:\Users\<you>\mysql-portable\mysql-8.4.3-winx64\bin\mysqld.exe --defaults-file=C:/Users/<you>/mysql-portable/my.ini --console
```

Terminal 2 (backend):
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Terminal 3 (frontend):
```powershell
cd frontend
npm install
copy .env.example .env
npm run dev
```

Open **http://localhost:5173**, register an account and sign in. Then upload a dataset, train the models, and scan URLs.

**API documentation (Swagger UI):** http://localhost:8000/docs (ReDoc: http://localhost:8000/redoc). Use `POST /api/auth/login` and click *Authorize* with the returned token.

| Group | Endpoints |
|---|---|
| Auth | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password` |
| Scans | `POST /api/scan`, `GET /api/scan/{id}`, `GET /api/scans` (q, classification, status, date_from, date_to, sort_by, sort_dir, page, page_size), `DELETE /api/scan/{id}` |
| Analytics | `GET /api/analytics/overview`, `/severity`, `/detection-trends`, `/model-performance`, `/research-evaluation` |
| Datasets | `POST /api/datasets/upload`, `GET /api/datasets`, `GET /api/datasets/{id}` |
| Models | `POST /api/models/train`, `GET /api/models`, `GET /api/models/evaluation`, `GET /api/models/training-runs/{id}`, `POST /api/models/{id}/activate` |
| Reports | `GET /api/reports/{id}/json`, `GET /api/reports/{id}/pdf`, `GET /api/reports/export/csv` |
| Health | `GET /api/health` |

---

## 8. Testing

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest -q                                   # isolated temporary SQLite database
$env:PHISHGUARD_TEST_DB="mysql+pymysql://phishguard:<password>@127.0.0.1:3306/phishguard_test?charset=utf8mb4"
pytest -q                                   # same suite against a MySQL test database
```

The suite covers:
- URL validation and normalization; SSRF and DNS-rebinding protection; redirect validation and limits; response size limits.
- Feature extraction; DNS (NXDOMAIN, timeouts, private answers); RDAP parsing and lookup; Google Safe Browsing, PhishTank and OpenPhish (mocked).
- The decision engine; dataset validation; model training, serialization, loading and prediction (on a small programmatically generated dataset used only to exercise the code paths); Shapley additivity; missing-model handling.
- Authentication (hashing, logout revocation, password change); per-user isolation; scan processing including failures; database persistence of every table; analytics, dataset, model and report endpoints; rate limiting.

The tests contact no external services.

---

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| MySQL aborts with `The innodb_system data file 'ibdata1' must be writable` | Another `mysqld` is already running on the same data folder (check with `Get-Process mysqld`). Use the running one, or stop it first. `.\start-mysql.ps1` detects this automatically. |
| `Can't connect to MySQL server on 127.0.0.1` | Start `mysqld` (Terminal 1) and check `DATABASE_URL` in `backend/.env`. |
| `Access denied for user 'phishguard'` | The password in `DATABASE_URL` must match the `CREATE USER` statement. URL-encode special characters. |
| Frontend shows "Cannot reach the API" | Start the backend on port 8000. Check `frontend/.env` and `CORS_ORIGINS`. |
| Every scan says "ML model unavailable" | No model has been trained yet, or the active model file was deleted. Train from the **Models** page. |
| `Rate limit exceeded` (HTTP 429) | Wait for the period in the message, or raise `SCAN_RATE_LIMIT_PER_MINUTE`. |
| Threat-intel source `unavailable` / `not_configured` | Add `GOOGLE_SAFE_BROWSING_API_KEY`. PhishTank may rate-limit anonymous clients. OpenPhish needs internet access. These states are shown, never treated as clean. |
| Dataset INVALID: "Label column is numeric" | Set *Phishing label value* (e.g. `0` for PhiUSIIL). |
| Training is slow or uses too much memory | Lower `TRAINING_MAX_ROWS` or `SVM_RBF_MAX_ROWS` in `.env`. |
| `alembic upgrade head` fails | The `phishguard` database must exist and the user needs privileges on it. |

---

## 10. Research limitations

- **Lexical models only see the URL string.** Their accuracy depends heavily on how the training dataset was collected. The domain-separated and external results are the realistic ones. The random-split result is shown only to illustrate leakage.
- **Dataset age and bias:** the training data is from 2020. Phishing techniques, TLD abuse and hosting patterns change quickly. The dataset biases described in section 5 affect what the model learns (e.g. subdomain counts).
- **Multi-layer experiments on historical data are biased:** most old phishing URLs are offline, so DNS and RDAP signals look stronger than they would on live phishing. No claim is made that multi-layer detection improves accuracy on current threats; demonstrating that requires a fresh, labelled, live sample.
- **"Previously unseen URL" detection is experimental.** Abstention reduces errors on confident decisions at the cost of coverage. It is not zero-day detection, and no such claim is made.
- **Model confidence is not a probability of maliciousness.** The SVM uses Platt scaling and other models report class scores. Confidence is calibrated only to the training distribution.
- **Threat-intelligence coverage** depends on API keys, rate limits and feed freshness. The absence of a match is never treated as evidence of safety.
- **HTTP inspection is static.** Pages are not rendered, so JavaScript-built phishing kits or cloaking (different content for scanners) are not detected by that layer. Wikipedia and some other sites answer automated clients with HTTP 403.
- **Rate limiting and token revocation** are designed for a single local server process.
- **Explanations are model-centric.** Shapley values describe what the model relied on, which may include dataset artefacts. They do not establish causal reasons why a URL is malicious.
