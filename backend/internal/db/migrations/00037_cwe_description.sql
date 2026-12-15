-- +goose Up

-- Store the CWE weakness description (from the MITRE research-view CSV) so the
-- CWE explorer can show what each weakness is, not just its name.
ALTER TABLE cwe ADD COLUMN description text NOT NULL DEFAULT '';

-- +goose Down

ALTER TABLE cwe DROP COLUMN description;
