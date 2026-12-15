# Pahredar

A self-hosted security intelligence app. It puts CVEs, exploits, advisories,
detection rules and security standards in one place on your own machine, linked
to each other and searchable.

## Install

You need Docker with Compose v2, git, and about 10 GB of free disk space.

```sh
curl -fsSL https://raw.githubusercontent.com/SHIVAM-SHARMA-766/pahredar/main/install.sh | bash
```

This clones the repository to `~/pahredar`, writes a `.env` with random
passwords, builds the containers and prints the address and your login. The app
opens at <http://localhost:3001>.

The first data download starts by itself and runs in the background. Pages stay
empty until it finishes.

Prefer to read the script first? Clone the repository and run `./install.sh`.

## What you get

- **CVE explorer**: every published CVE with CVSS, EPSS, CISA KEV status,
  affected products, public exploits and a search language.
- **Detection**: Sigma, Suricata, Snort, YARA, Splunk, Elastic, Nmap and
  Greenbone checks that name a CVE.
- **Knowledge base**: MITRE ATT&CK, CWE, CAPEC, D3FEND and CAR, plus OWASP
  ASVS, MASVS, WSTG and the Top 10 lists.
- **Standards**: NIST CSF 2.0, SP 800-53, SP 800-171, SSDF, CISA CPG, and
  plain-language summaries of ISO 27001, PCI DSS, SOC 2 and the CIS Controls.
- **News and advisories**: security news, vendor bulletins and government
  advisories, tagged with the CVEs and techniques they mention.
- **Endpoint scanner**: a passive check of a site's TLS, DNS, email security,
  headers, technology and exposed paths.
- **IP scanner**: one address checked against blocklists, network and
  location data.
- **SBOM scanner**: upload a CycloneDX file and see its known vulnerabilities.

## How the data arrives

Your install downloads its data from the Pahredar hub at `pahredar.dev2ops.in`:
one full snapshot first, then small hourly updates. Each release is signed, and
the app checks the signature and every file's SHA-256 before it uses anything.

Syncing only downloads files; it sends nothing about you or your scans. Some
features call other services when you use them: live lookups on a CVE page ask
the sources shown there, the scanners contact the target and public lookup
services such as DNS and certificate logs, and the SBOM scanner sends package
names and versions to [OSV](https://osv.dev).

## Everyday commands

Run these in `~/pahredar`:

| To | Run |
|---|---|
| Update | `./install.sh` after `git pull` |
| Stop | `docker compose down` |
| Start | `docker compose up -d` |
| See logs | `docker compose logs -f backend` |
| Remove the app and all its data | `docker compose down -v` |

## Settings

Settings live in `.env`; [.env.example](.env.example) explains each one. Run
`docker compose up -d` after a change. The app listens on `127.0.0.1` only. To
serve it to others, put it behind an HTTPS reverse proxy and set
`AUTH_COOKIE_SECURE=true`.

## Development

```sh
cd backend && go test ./...
cd frontend && npm ci && npm run build
```

The backend is Go with PostgreSQL, and the frontend is React with Vite.

## Licence

The code is [AGPL-3.0](LICENSE). The data belongs to its sources, under the
terms in [docs/data-licences.md](docs/data-licences.md).
