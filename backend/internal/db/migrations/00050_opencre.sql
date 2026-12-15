-- +goose Up

-- OpenCRE (OWASP Common Requirement Enumeration) topics: each security topic
-- with the standards/sections that cover it (ASVS, CWE, NIST 800-53, OWASP
-- Cheat Sheets, WSTG, ISO 27001, …). The cross-reference glue of the knowledge
-- base. Standards are stored inline as JSON.
CREATE TABLE opencre_topic (
    id        text NOT NULL PRIMARY KEY,
    name      text NOT NULL,
    grp       text NOT NULL DEFAULT '',
    standards jsonb NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX opencre_topic_grp_idx ON opencre_topic (grp);

-- +goose Down

DROP TABLE opencre_topic;
