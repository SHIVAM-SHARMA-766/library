-- +goose Up

-- The full MITRE ATT&CK Enterprise matrix (Module 5 knowledge base): tactics
-- (columns) and (sub-)techniques. Distinct from attack_mapping, which only links
-- specific CVEs to techniques; these tables hold the whole taxonomy.
CREATE TABLE attack_tactic (
    id          text PRIMARY KEY,            -- TA0001
    name        text NOT NULL,
    shortname   text NOT NULL,               -- initial-access
    description text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    ord         int  NOT NULL DEFAULT 0
);

CREATE TABLE attack_technique (
    id          text PRIMARY KEY,            -- T1059 or T1059.001
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    tactics     text[] NOT NULL DEFAULT '{}',-- tactic shortnames
    is_sub      boolean NOT NULL DEFAULT false,
    parent      text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT ''
);

CREATE INDEX attack_technique_tactics_idx ON attack_technique USING gin (tactics);
CREATE INDEX attack_technique_parent_idx  ON attack_technique (parent);

-- +goose Down

DROP TABLE attack_technique;
DROP TABLE attack_tactic;
