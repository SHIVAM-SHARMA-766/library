-- +goose Up
-- What each feed article mentions beyond CVE IDs, for the news and advisory
-- pages: indicators (IPs, domains, URLs, hashes), ATT&CK techniques, threat
-- actors, malware, vendors and topics. body keeps the article text read from
-- the page (FetchPage feeds) so articles can be re-tagged when the extractor
-- improves; tag_version marks which extractor version tagged a row.
ALTER TABLE feed_article
    ADD COLUMN body text,
    ADD COLUMN entities jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN tag_version int NOT NULL DEFAULT 0;
CREATE INDEX feed_article_entities_idx ON feed_article USING gin (entities jsonb_path_ops);
CREATE INDEX feed_article_tag_version_idx ON feed_article (tag_version);

-- +goose Down
DROP INDEX feed_article_tag_version_idx;
DROP INDEX feed_article_entities_idx;
ALTER TABLE feed_article DROP COLUMN tag_version, DROP COLUMN entities, DROP COLUMN body;
