-- +goose Up

-- Threat-intelligence indicators of compromise (Module 2): malicious IPs,
-- domains, URLs and file hashes ingested from public feeds (abuse.ch Feodo
-- Tracker, ThreatFox, …). Each row keeps its source, threat/malware context,
-- confidence and freshness so the UI can show attribution and recency.
CREATE TABLE ioc (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    type        text NOT NULL,                 -- ip | domain | url | hash
    value       text NOT NULL,
    source      text NOT NULL,                 -- feodo | threatfox | urlhaus
    threat_type text NOT NULL DEFAULT '',      -- botnet_cc | payload_delivery | phishing | ...
    malware     text NOT NULL DEFAULT '',
    confidence  int  NOT NULL DEFAULT 0,        -- 0–100
    reference   text NOT NULL DEFAULT '',
    first_seen  timestamptz,
    last_seen   timestamptz,
    synced_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (type, value, source)
);

CREATE INDEX ioc_type_idx     ON ioc (type);
CREATE INDEX ioc_lastseen_idx ON ioc (last_seen DESC NULLS LAST);
CREATE INDEX ioc_value_idx    ON ioc (value);
CREATE INDEX ioc_malware_idx  ON ioc (malware);

-- +goose Down

DROP TABLE ioc;
