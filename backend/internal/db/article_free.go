package db

import "context"

// ArticleExtra is empty.
type ArticleExtra struct{}

func (s *Store) articleExtra(context.Context, *ArticleDetail, []string) error { return nil }
