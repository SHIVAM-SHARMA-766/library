-- +goose Up

-- OWASP MASVS (Mobile Application Security Verification Standard) controls.
CREATE TABLE masvs_control (
    id          text NOT NULL PRIMARY KEY,
    group_id    text NOT NULL DEFAULT '',
    group_title text NOT NULL DEFAULT '',
    statement   text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    ord         int  NOT NULL DEFAULT 0
);

-- OWASP WSTG (Web Security Testing Guide) checklist tests.
CREATE TABLE wstg_test (
    id          text NOT NULL PRIMARY KEY,
    category    text NOT NULL DEFAULT '',
    category_id text NOT NULL DEFAULT '',
    name        text NOT NULL DEFAULT '',
    reference   text NOT NULL DEFAULT '',
    objectives  jsonb NOT NULL DEFAULT '[]'::jsonb,
    ord         int  NOT NULL DEFAULT 0
);

-- +goose Down

DROP TABLE wstg_test;
DROP TABLE masvs_control;
