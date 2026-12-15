-- +goose Up

-- MITRE D3FEND defensive techniques — the defensive counterpart to ATT&CK.
-- Seven tactics (Model, Harden, Detect, Isolate, Deceive, Evict, Restore), each
-- a tree of techniques. is_branch marks a grouping category (no definition).
CREATE TABLE d3fend_technique (
    id         text NOT NULL PRIMARY KEY,
    name       text NOT NULL,
    tactic     text NOT NULL,
    parent     text NOT NULL DEFAULT '',
    is_branch  boolean NOT NULL DEFAULT false,
    definition text NOT NULL DEFAULT ''
);

CREATE INDEX d3fend_technique_tactic_idx ON d3fend_technique (tactic);
CREATE INDEX d3fend_technique_parent_idx ON d3fend_technique (parent);

-- +goose Down

DROP TABLE d3fend_technique;
