-- +goose Up

-- One ATT&CK knowledge base per matrix domain (enterprise, ics, mobile) in the
-- same tables. IDs overlap across domains (Mobile reuses T-numbers, groups and
-- software appear in several domains with different technique sets), so the
-- domain is part of every key. Replaces the tactics/techniques-only
-- attack_domain_* tables, whose rows move across.
ALTER TABLE attack_tactic     ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_technique  ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_group      ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_software   ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_mitigation ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_campaign   ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';
ALTER TABLE attack_datasource ADD COLUMN domain text NOT NULL DEFAULT 'enterprise';

ALTER TABLE attack_tactic     DROP CONSTRAINT attack_tactic_pkey,     ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_technique  DROP CONSTRAINT attack_technique_pkey,  ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_group      DROP CONSTRAINT attack_group_pkey,      ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_software   DROP CONSTRAINT attack_software_pkey,   ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_mitigation DROP CONSTRAINT attack_mitigation_pkey, ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_campaign   DROP CONSTRAINT attack_campaign_pkey,   ADD PRIMARY KEY (domain, id);
ALTER TABLE attack_datasource DROP CONSTRAINT attack_datasource_pkey, ADD PRIMARY KEY (domain, id);

DROP INDEX attack_technique_parent_idx;
CREATE INDEX attack_technique_parent_idx ON attack_technique (domain, parent);

INSERT INTO attack_tactic (domain, id, name, shortname, ord)
SELECT domain, id, name, shortname, ord FROM attack_domain_tactic;

INSERT INTO attack_technique (domain, id, name, description, tactics, is_sub, parent, url, platforms)
SELECT domain, id, name, description, tactics, is_sub, parent, url, platforms FROM attack_domain_technique;

DROP TABLE attack_domain_technique;
DROP TABLE attack_domain_tactic;

-- +goose Down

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

INSERT INTO attack_domain_tactic (domain, id, name, shortname, ord)
SELECT domain, id, name, shortname, ord FROM attack_tactic WHERE domain <> 'enterprise';
INSERT INTO attack_domain_technique (domain, id, name, description, tactics, is_sub, parent, url, platforms)
SELECT domain, id, name, description, tactics, is_sub, parent, url, platforms FROM attack_technique WHERE domain <> 'enterprise';

DELETE FROM attack_tactic     WHERE domain <> 'enterprise';
DELETE FROM attack_technique  WHERE domain <> 'enterprise';
DELETE FROM attack_group      WHERE domain <> 'enterprise';
DELETE FROM attack_software   WHERE domain <> 'enterprise';
DELETE FROM attack_mitigation WHERE domain <> 'enterprise';
DELETE FROM attack_campaign   WHERE domain <> 'enterprise';
DELETE FROM attack_datasource WHERE domain <> 'enterprise';

DROP INDEX attack_technique_parent_idx;
CREATE INDEX attack_technique_parent_idx ON attack_technique (parent);

ALTER TABLE attack_tactic     DROP CONSTRAINT attack_tactic_pkey,     ADD PRIMARY KEY (id);
ALTER TABLE attack_technique  DROP CONSTRAINT attack_technique_pkey,  ADD PRIMARY KEY (id);
ALTER TABLE attack_group      DROP CONSTRAINT attack_group_pkey,      ADD PRIMARY KEY (id);
ALTER TABLE attack_software   DROP CONSTRAINT attack_software_pkey,   ADD PRIMARY KEY (id);
ALTER TABLE attack_mitigation DROP CONSTRAINT attack_mitigation_pkey, ADD PRIMARY KEY (id);
ALTER TABLE attack_campaign   DROP CONSTRAINT attack_campaign_pkey,   ADD PRIMARY KEY (id);
ALTER TABLE attack_datasource DROP CONSTRAINT attack_datasource_pkey, ADD PRIMARY KEY (id);

ALTER TABLE attack_tactic     DROP COLUMN domain;
ALTER TABLE attack_technique  DROP COLUMN domain;
ALTER TABLE attack_group      DROP COLUMN domain;
ALTER TABLE attack_software   DROP COLUMN domain;
ALTER TABLE attack_mitigation DROP COLUMN domain;
ALTER TABLE attack_campaign   DROP COLUMN domain;
ALTER TABLE attack_datasource DROP COLUMN domain;
