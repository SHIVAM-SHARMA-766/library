package db

import "context"

// ASVSRequirement is one OWASP ASVS verification requirement.
type ASVSRequirement struct {
	ReqID       string `json:"req_id"`
	ChapterID   string `json:"chapter_id"`
	ChapterName string `json:"chapter_name"`
	SectionID   string `json:"section_id"`
	SectionName string `json:"section_name"`
	Description string `json:"description"`
	Level       int    `json:"level"`
}

// ASVSRow is the ingestion shape (carries the feed order).
type ASVSRow struct {
	ReqID       string
	ChapterID   string
	ChapterName string
	SectionID   string
	SectionName string
	Description string
	Level       int
	Order       int
}

// ReplaceASVS makes the asvs_requirement table equal to rows.
func (s *Store) ReplaceASVS(ctx context.Context, rows []ASVSRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.ReqID, r.ChapterID, r.ChapterName, r.SectionID, r.SectionName, r.Description, r.Level, r.Order}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "asvs_requirement",
		columns: []string{"req_id", "chapter_id", "chapter_name", "section_id", "section_name", "description", "level", "ord"},
		key:     []string{"req_id"},
		rows:    data,
	})
}

// ListASVS returns every requirement in document order (for the checklist view).
func (s *Store) ListASVS(ctx context.Context) ([]ASVSRequirement, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT req_id, chapter_id, chapter_name, section_id, section_name, description, level
		FROM asvs_requirement ORDER BY ord, req_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ASVSRequirement{}
	for rows.Next() {
		var r ASVSRequirement
		if err := rows.Scan(&r.ReqID, &r.ChapterID, &r.ChapterName, &r.SectionID, &r.SectionName, &r.Description, &r.Level); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
