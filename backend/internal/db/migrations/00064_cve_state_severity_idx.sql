-- +goose Up

-- The CVE list total and the severity/KEV facets count every published CVE.
-- Without this index those counts read the whole cve heap (~650 MB), which on
-- a small server with little page cache takes 10+ seconds per request. With
-- (state, severity, id) the counts become an index-only scan of ~15 MB.
-- IF NOT EXISTS: the production server got this index by hand before the
-- migration existed.
CREATE INDEX IF NOT EXISTS cve_state_severity_idx ON cve (state, severity, id);

-- +goose Down

DROP INDEX IF EXISTS cve_state_severity_idx;
