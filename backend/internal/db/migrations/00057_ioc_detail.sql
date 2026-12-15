-- +goose Up
-- Feed fields beyond the core columns (port, ASN, country, hostname, tags,
-- reporter, malware aliases, Malpedia link, feed ids), kept for the indicator
-- detail page.
ALTER TABLE ioc ADD COLUMN detail jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE ioc DROP COLUMN detail;
