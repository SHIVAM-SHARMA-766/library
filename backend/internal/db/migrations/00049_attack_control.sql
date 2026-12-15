-- +goose Up

-- MITRE ATT&CK technique → NIST SP 800-53 Rev 5 control "mitigates" mappings
-- (Center for Threat-Informed Defense). The data-backed bridge from an adversary
-- technique to the security controls that counter it.
CREATE TABLE attack_control (
    control_id     text NOT NULL,
    control_name   text NOT NULL DEFAULT '',
    family         text NOT NULL DEFAULT '',
    technique_id   text NOT NULL,
    technique_name text NOT NULL DEFAULT '',
    PRIMARY KEY (control_id, technique_id)
);

CREATE INDEX attack_control_tech_idx ON attack_control (technique_id);
CREATE INDEX attack_control_family_idx ON attack_control (family);

-- +goose Down

DROP TABLE attack_control;
