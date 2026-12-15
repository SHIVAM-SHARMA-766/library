package platform

// Scope is empty: every signed-in user reaches all of the data their role
// allows.
type Scope struct{}

// FullScope reaches everything.
func FullScope() Scope { return Scope{} }
