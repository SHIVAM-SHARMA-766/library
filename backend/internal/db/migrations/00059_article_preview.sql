-- +goose Up
-- A readable preview of the article (its opening paragraphs, headings and
-- list items, capped at a few thousand characters) for the article page.
ALTER TABLE feed_article ADD COLUMN preview text;

-- +goose Down
ALTER TABLE feed_article DROP COLUMN preview;
