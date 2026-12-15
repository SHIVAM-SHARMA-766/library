-- +goose Up

-- NIST Cybersecurity Framework (CSF) 2.0 Core: functions → categories →
-- subcategories. A browsable compliance catalogue in the knowledge base.
CREATE TABLE csf_element (
    id     text NOT NULL PRIMARY KEY,
    kind   text NOT NULL,          -- function | category | subcategory
    parent text NOT NULL DEFAULT '',
    func   text NOT NULL DEFAULT '',
    title  text NOT NULL DEFAULT '',
    body   text NOT NULL DEFAULT '',
    ord    int  NOT NULL DEFAULT 0
);

CREATE INDEX csf_element_ord_idx ON csf_element (ord);

-- +goose Down

DROP TABLE csf_element;
