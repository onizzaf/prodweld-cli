# Audit Blind-Spot Ledger

Every time a real bug escapes to staging or production, log it here and add a matching regression check so the exact same bug class can never return silently.

| Date | Incident / Bug Class | Root Cause | Surviving Check Added | Status |
| :--- | :--- | :--- | :--- | :--- |
| YYYY-MM-DD | Example: Exposed `.env` | Missing `.gitignore` rule | `secrets.auditor.ts` | Active |

## Known Scope Boundaries (Not Covered by Automated Static/Public Scans)
- Authenticated post-login multi-step user journeys (requires seeded test accounts)
- Cloud provider IAM console settings outside the repository
- Active penetration testing / SQL injection fuzzing against live production databases
