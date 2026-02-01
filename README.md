# HeaderHunter (`headerhunter`)

Fast HTTP response header triage for web pentesting.

This tool does not exploit anything. It just highlights common misconfigurations:
- missing security headers (CSP, HSTS, XFO, etc.)
- suspicious cookie flag omissions
- one obvious CORS footgun (wildcard + credentials)

## Install (Kali)

```bash
python3 -m pip install -e .
```

## Usage

`urls.txt`
```txt
https://example.com
https://app.example.com
```

Run:

```bash
headerhunter --urls urls.txt --json report.json
```

## Notes

- Results are heuristics (high-signal, not perfect).
- Always validate findings manually.

## License

MIT
