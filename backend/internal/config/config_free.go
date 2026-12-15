package config

// Extra and SourceIntervals are empty: there are no further settings.
type (
	Extra           struct{}
	SourceIntervals struct{}
)

func loadExtra(*Config) ([]durationVar, error) { return nil, nil }

func checkExtra(*Config) error { return nil }
