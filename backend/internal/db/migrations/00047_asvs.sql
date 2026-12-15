-- +goose Up

-- OWASP Application Security Verification Standard (ASVS) requirements — a
-- browsable checklist in the knowledge base, grouped by chapter/section and
-- tagged with the verification level (1/2/3) at which each applies.
CREATE TABLE asvs_requirement (
    req_id       text NOT NULL PRIMARY KEY,
    chapter_id   text NOT NULL,
    chapter_name text NOT NULL,
    section_id   text NOT NULL,
    section_name text NOT NULL,
    description  text NOT NULL,
    level        int  NOT NULL DEFAULT 0,
    ord          int  NOT NULL DEFAULT 0
);

CREATE INDEX asvs_requirement_chapter_idx ON asvs_requirement (ord);

-- +goose Down

DROP TABLE asvs_requirement;
