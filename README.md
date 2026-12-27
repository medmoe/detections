# Detections

Sigma rules I write while learning detection engineering. Each rule has tests: lines it must match
and innocent lines it must not match. All sample data is synthetic.

## Rules

### SQL injection attempt in a URL query string

[`rules/web/sqli_in_url_query.yml`](rules/web/sqli_in_url_query.yml) · level: medium · ATT&CK: T1190

**What it catches**
- A quote followed by a condition: `' OR 1=1`
- A numeric condition without a quote: `5 OR 1=1`
- Reading another table: `UNION SELECT`
- Time delays: `pg_sleep(5)`
- A quote followed by a comment: `admin'--`

**What it misses**
- Payloads in a POST body or a header: access logs normally don't record them.
- Conditions with neither a quote nor a number comparison, such as `id=5 OR true`.
- Payloads that are encoded or written in ways the patterns don't expect.

**Likely false positives:** a search with a quote and a double hyphen, sites where people search for
SQL code, and authorised security scans.

**What an alert means:** someone *tried*. It doesn't show that the attack worked. Next, compare the
response size with normal requests to the same page, and check what else the IP address did.

## Run the checks

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -v
.venv/bin/sigma check rules
```

The tests read the patterns from the rule file and apply them with Python's `re`. A SIEM's regex
engine can behave differently, so test the converted query there too.
