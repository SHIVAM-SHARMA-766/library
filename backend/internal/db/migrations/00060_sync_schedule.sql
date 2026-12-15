-- +goose Up
-- Operator overrides of a sync source's schedule: a custom interval (NULL =
-- the built-in default) and a pause switch. Applied by the scheduler at
-- start-up and whenever an admin changes them.
CREATE TABLE sync_schedule (
    source           text PRIMARY KEY,
    interval_seconds integer CHECK (interval_seconds IS NULL OR interval_seconds >= 300),
    paused           boolean NOT NULL DEFAULT false,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    updated_by       text NOT NULL DEFAULT ''
);

-- +goose Down
DROP TABLE sync_schedule;
