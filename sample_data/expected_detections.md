# Expected Parsing & Detection Results for `simulated_security.log`

Downloadable inside LogWatch via **Upload Logs → Download sample .log** (`/api/logs/sample-download`) or loaded directly with **Load Simulated Dataset**.

## Ingestion & Parsing Summary (Default Thresholds)

- **Total lines**: `33`
- **Processed events**: `33`
- **Skipped blank lines**: `0`
- **Event types**:
  - `login_success`: 3 (`maya`, `liam`, `rose`)
  - `login_failed`: 12 (8 targeting `admin` from `203.0.113.45`, 4 targeting distinct accounts from `198.51.100.77`)
  - `admin_access`: 2 (`admin` login from `203.0.113.45`, `root` maintenance session from `10.24.0.5`)
  - `logout`: 2 (`rose`, `maya`)
  - `privilege_change`: 1 (`svc_deploy` granted `admin` role by `root` from `10.24.0.5`)
  - `unauthorized_access`: 1 (`contractor_02` attempting `/api/internal/keys` from `192.0.2.88`)
  - `application_error`: 11 (error/critical burst from `09:10:01` to `09:12:10`)
  - `unstructured`: 1 (preserved diagnostic line without timestamp)
- **Event severity counts**: `Critical: 1`, `High: 17`, `Medium: 9`, `Low: 6` (27 suspicious events total in Dashboard KPI)

## Expected Security Alerts (`9` Alerts Total)

| # | Detection Rule | Severity | Source IP | Username | Matching Events | Time Window (UTC) |
|---|---|---|---|---|---:|---|
| 1 | Repeated Failed Login Attempts | High | `203.0.113.45` | `admin` | 8 | `08:22:05Z` – `08:24:33Z` |
| 2 | Possible Brute-Force Activity | Critical | `203.0.113.45` | `admin` | 8 | `08:22:05Z` – `08:24:33Z` |
| 3 | Suspicious Login Activity | High | `203.0.113.45` | `admin` | 9 | `08:22:05Z` – `08:26:01Z` |
| 4 | Multiple Accounts Targeted | High | `198.51.100.77` | `analyst_1, billing_svc, devops, ops_lead` | 4 | `08:30:14Z` – `08:31:39Z` |
| 5 | Privilege-Related Activity | Medium | `203.0.113.45` | `admin` | 1 | `08:26:01Z` |
| 6 | Privilege-Related Activity | Medium | `10.24.0.5` | — | 1 | `09:01:10Z` |
| 7 | Privilege-Related Activity | High | `10.24.0.5` | `svc_deploy` | 1 | `09:02:00Z` |
| 8 | Privilege-Related Activity | High | `192.0.2.88` | `contractor_02` | 1 | `09:03:18Z` |
| 9 | Application Error Spike | High | — | — | 11 | `09:10:01Z` – `09:12:10Z` |

*(Alert severity distribution: `Critical: 1`, `High: 6`, `Medium: 2`, `Low: 0`.)*
