-- +goose Up

-- GitHub Security Advisories (GHSA) as a first-class, browsable feed (Module 1
-- supply-chain intelligence) — distinct from the CVE store, since many advisories
-- are package-scoped and some have no CVE id.
CREATE TABLE advisory (
    ghsa_id     text PRIMARY KEY,            -- GHSA-xxxx-xxxx-xxxx
    cve_id      text NOT NULL DEFAULT '',
    summary     text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT '',    -- critical | high | medium | low
    published   timestamptz,
    url         text NOT NULL DEFAULT '',
    ecosystems  text[] NOT NULL DEFAULT '{}',
    packages    text[] NOT NULL DEFAULT '{}',-- ecosystem:name
    cwe_ids     text[] NOT NULL DEFAULT '{}',
    synced_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX advisory_published_idx ON advisory (published DESC NULLS LAST);
CREATE INDEX advisory_severity_idx  ON advisory (severity);
CREATE INDEX advisory_cve_idx       ON advisory (cve_id);
CREATE INDEX advisory_eco_idx       ON advisory USING gin (ecosystems);
CREATE INDEX advisory_pkg_idx       ON advisory USING gin (packages);

-- +goose Down

DROP TABLE advisory;
