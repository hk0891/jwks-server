# JWKS Server (Project 1)

## Endpoints
- `GET /jwks` : returns JWKS with ONLY unexpired public keys
- `POST /auth` : returns a signed JWT (RS256) using the active key
- `POST /auth?expired` : returns a signed JWT using the expired key and expired exp

## Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8080
