-- +goose Up

-- Richer ATT&CK technique detail for the explorer: detection guidance, the
-- platforms it applies to, and the mitigations that counter it.
ALTER TABLE attack_technique ADD COLUMN detection   text   NOT NULL DEFAULT '';
ALTER TABLE attack_technique ADD COLUMN platforms   text[] NOT NULL DEFAULT '{}';
ALTER TABLE attack_technique ADD COLUMN mitigations jsonb  NOT NULL DEFAULT '[]';

-- +goose Down

ALTER TABLE attack_technique DROP COLUMN mitigations;
ALTER TABLE attack_technique DROP COLUMN platforms;
ALTER TABLE attack_technique DROP COLUMN detection;
