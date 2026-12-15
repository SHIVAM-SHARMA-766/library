-- +goose Up

-- The dashboard counts recently published CVEs by day and severity. With only
-- the date index each of those rows is read from the cve heap (~650 MB, wide
-- JSON rows), which takes 10+ seconds on a small server. Everything the
-- counts need is in this index, so they become an index-only scan.
CREATE INDEX cve_state_published_idx ON cve (state, date_published, severity);

-- An index-only scan still visits the heap for rows changed since the last
-- vacuum, and recent CVEs change the most. Vacuum after 2% of rows, not 20%.
ALTER TABLE cve SET (autovacuum_vacuum_scale_factor = 0.02);

-- +goose Down

ALTER TABLE cve RESET (autovacuum_vacuum_scale_factor);
DROP INDEX cve_state_published_idx;
