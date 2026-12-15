-- +goose Up

-- Precomputed CWE → matching-CVE counts, so the CWE explorer list does not run a
-- correlated subquery over the whole cve table (433k+ rows) per weakness on each
-- request. Refreshed alongside the other stats.
CREATE TABLE cwe_count (
    cwe_id text PRIMARY KEY,
    n      int  NOT NULL DEFAULT 0
);

-- +goose Down

DROP TABLE cwe_count;
