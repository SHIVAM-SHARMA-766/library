-- +goose Up

-- Security frameworks beyond the ATT&CK-mapped 800-53 subset: the full NIST
-- SP 800-53 catalogue, SP 800-171, the SSDF, CISA's CPGs, and original
-- plain-language summaries of ISO/IEC 27001, PCI DSS, SOC 2 and CIS Controls.
-- One row per family / control / enhancement / task, keyed by framework.
CREATE TABLE framework_control (
    framework text NOT NULL,
    id        text NOT NULL,
    parent    text NOT NULL DEFAULT '',
    kind      text NOT NULL,
    title     text NOT NULL DEFAULT '',
    statement text NOT NULL DEFAULT '',
    guidance  text NOT NULL DEFAULT '',
    practice  text[] NOT NULL DEFAULT '{}',
    related   text[] NOT NULL DEFAULT '{}', -- ids in the same framework
    refs      jsonb  NOT NULL DEFAULT '[]', -- [{source, framework?, ids}] into other frameworks
    attrs     jsonb  NOT NULL DEFAULT '{}',
    ord       int    NOT NULL DEFAULT 0,
    PRIMARY KEY (framework, id)
);

CREATE INDEX framework_control_parent_idx ON framework_control (framework, parent);

-- +goose Down

DROP TABLE framework_control;
