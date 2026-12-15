-- +goose Up

-- What a free-edition install has applied from the hub (internal/hubsync):
-- one row. seq is the last release applied (0 = nothing yet); notices are
-- the data licences from that manifest, shown on the Data licences page.
CREATE TABLE hub_state (
    id           boolean     PRIMARY KEY DEFAULT true CHECK (id),
    url          text        NOT NULL,
    seq          bigint      NOT NULL DEFAULT 0,
    schema       bigint      NOT NULL DEFAULT 0, -- the hub's migration version
    generated_at timestamptz,                    -- the applied manifest's time
    applied_at   timestamptz,
    notices      jsonb       NOT NULL DEFAULT '[]'
);

-- +goose Down

DROP TABLE hub_state;
