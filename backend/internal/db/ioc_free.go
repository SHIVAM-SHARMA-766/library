package db

import "context"

// IOCExtra is empty.
type IOCExtra struct{}

func (s *Store) iocExtra(context.Context, *IOCDetail) error { return nil }
