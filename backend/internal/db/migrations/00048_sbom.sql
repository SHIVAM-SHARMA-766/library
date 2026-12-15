-- +goose Up

-- Uploaded SBOMs (CycloneDX) scanned against OSV; their components carry the
-- OSV vulnerability ids found for them.
CREATE TABLE sbom (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name             text NOT NULL,
    format           text NOT NULL DEFAULT 'cyclonedx',
    created_at       timestamptz NOT NULL DEFAULT now(),
    component_count  int NOT NULL DEFAULT 0,
    vulnerable_count int NOT NULL DEFAULT 0,
    vuln_count       int NOT NULL DEFAULT 0
);

CREATE TABLE sbom_component (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sbom_id   bigint NOT NULL REFERENCES sbom(id) ON DELETE CASCADE,
    name      text NOT NULL,
    version   text NOT NULL DEFAULT '',
    ecosystem text NOT NULL DEFAULT '',
    purl      text NOT NULL DEFAULT '',
    vuln_ids  text[] NOT NULL DEFAULT '{}'
);

CREATE INDEX sbom_component_sbom_idx ON sbom_component (sbom_id);

-- +goose Down

DROP TABLE sbom_component;
DROP TABLE sbom;
