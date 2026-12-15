-- +goose Up

-- The non-Enterprise ATT&CK matrices (ICS, Mobile). Kept separate from the
-- Enterprise tables because their tactic and technique IDs overlap with
-- Enterprise's (e.g. Mobile reuses T-numbers), so the domain is part of the key.
CREATE TABLE attack_domain_tactic (
    domain    text NOT NULL,
    id        text NOT NULL,
    name      text NOT NULL,
    shortname text NOT NULL DEFAULT '',
    ord       int  NOT NULL DEFAULT 0,
    PRIMARY KEY (domain, id)
);

CREATE TABLE attack_domain_technique (
    domain      text NOT NULL,
    id          text NOT NULL,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    tactics     text[] NOT NULL DEFAULT '{}',
    is_sub      boolean NOT NULL DEFAULT false,
    parent      text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    platforms   text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (domain, id)
);

CREATE INDEX attack_domain_technique_parent_idx ON attack_domain_technique (domain, parent);

-- +goose Down

DROP TABLE attack_domain_technique;
DROP TABLE attack_domain_tactic;
