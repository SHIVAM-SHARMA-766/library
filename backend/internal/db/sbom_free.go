package db

// SBOMOwner is empty: an SBOM stands on its own.
type SBOMOwner struct{}

const (
	sbomOwnerCols = ""
	sbomOwnerJoin = ""
)

func (o *SBOMOwner) targets() []any { return nil }

func (o SBOMOwner) insert() (string, []any) { return "", nil }
