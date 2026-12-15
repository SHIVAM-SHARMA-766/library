-- +goose Up

-- Rich CWE detail (abstraction, extended description, likelihood, consequences,
-- mitigations, observed examples, related weaknesses) parsed from the MITRE CSV,
-- so the CWE explorer can show a full, comprehensible weakness page.
ALTER TABLE cwe ADD COLUMN detail jsonb NOT NULL DEFAULT '{}';

-- +goose Down

ALTER TABLE cwe DROP COLUMN detail;
