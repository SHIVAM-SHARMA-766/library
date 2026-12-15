-- +goose Up

-- MITRE Cyber Analytics Repository (CAR): detection analytics, each mapped to
-- the ATT&CK techniques it helps detect (with coverage). Pairs with D3FEND and
-- the detection-rule corpus.
CREATE TABLE car_analytic (
    id         text NOT NULL PRIMARY KEY,
    title      text NOT NULL DEFAULT '',
    fields     jsonb NOT NULL DEFAULT '[]'::jsonb,
    techniques jsonb NOT NULL DEFAULT '[]'::jsonb,
    ord        int  NOT NULL DEFAULT 0
);

CREATE INDEX car_analytic_tech_idx ON car_analytic USING gin (techniques);

-- +goose Down

DROP TABLE car_analytic;
