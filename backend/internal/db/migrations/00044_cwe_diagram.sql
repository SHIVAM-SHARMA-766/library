-- +goose Up

-- Self-hosted copies of the CWE illustration diagrams (the hand-drawn PNGs MITRE
-- shows on some weakness pages). Stored locally so the knowledge base works
-- offline and no browsing is leaked to cwe.mitre.org. Only ~89 weaknesses have
-- one; the syncer downloads any that are missing after each CWE refresh.
CREATE TABLE cwe_diagram (
    cwe_id       text NOT NULL PRIMARY KEY REFERENCES cwe(id) ON DELETE CASCADE,
    img          bytea NOT NULL,
    content_type text  NOT NULL DEFAULT 'image/png'
);

-- +goose Down

DROP TABLE cwe_diagram;
