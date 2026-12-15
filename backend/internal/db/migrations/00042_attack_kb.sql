-- +goose Up

-- The rest of the MITRE ATT&CK knowledge base: threat-actor groups, software
-- (malware/tools), mitigations (first-class), campaigns and data sources, with
-- their relationships denormalised as id arrays. Techniques gain reverse links.

ALTER TABLE attack_technique ADD COLUMN groups       text[] NOT NULL DEFAULT '{}';
ALTER TABLE attack_technique ADD COLUMN software     text[] NOT NULL DEFAULT '{}';
ALTER TABLE attack_technique ADD COLUMN data_sources text[] NOT NULL DEFAULT '{}';

CREATE TABLE attack_group (
    id text PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '', aliases text[] NOT NULL DEFAULT '{}',
    techniques text[] NOT NULL DEFAULT '{}', software text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE attack_software (
    id text PRIMARY KEY, name text NOT NULL, type text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '', url text NOT NULL DEFAULT '',
    aliases text[] NOT NULL DEFAULT '{}', platforms text[] NOT NULL DEFAULT '{}',
    techniques text[] NOT NULL DEFAULT '{}', groups text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE attack_mitigation (
    id text PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '', techniques text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE attack_campaign (
    id text PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '', aliases text[] NOT NULL DEFAULT '{}',
    first_seen text NOT NULL DEFAULT '', last_seen text NOT NULL DEFAULT '',
    techniques text[] NOT NULL DEFAULT '{}', groups text[] NOT NULL DEFAULT '{}', software text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE attack_datasource (
    id text PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '', platforms text[] NOT NULL DEFAULT '{}'
);

-- +goose Down

DROP TABLE attack_datasource;
DROP TABLE attack_campaign;
DROP TABLE attack_mitigation;
DROP TABLE attack_software;
DROP TABLE attack_group;
ALTER TABLE attack_technique DROP COLUMN data_sources;
ALTER TABLE attack_technique DROP COLUMN software;
ALTER TABLE attack_technique DROP COLUMN groups;
