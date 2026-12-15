-- +goose Up

-- MITRE ATT&CK technique → MITRE D3FEND defensive technique "countered by"
-- mappings (resolved from the D3FEND API). Links offence to the defences that
-- counter it.
CREATE TABLE attack_d3fend (
    technique_id text NOT NULL,
    d3fend_id    text NOT NULL,
    d3fend_name  text NOT NULL DEFAULT '',
    PRIMARY KEY (technique_id, d3fend_id)
);

CREATE INDEX attack_d3fend_d3_idx ON attack_d3fend (d3fend_id);

-- +goose Down

DROP TABLE attack_d3fend;
