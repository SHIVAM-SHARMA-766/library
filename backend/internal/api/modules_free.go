package api

import (
	"context"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/hubsync"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/intel"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// editionModules: the free edition adds none.
func editionModules(*platform.Platform, *intel.Service) []platform.Module { return nil }

// dataLicences are the licences in the manifest this install last applied,
// with where and how far it has synced from the hub.
func dataLicences(ctx context.Context, p *platform.Platform) (licenceInfo, error) {
	st, err := (&hubsync.Client{Pool: p.Store.Pool()}).State(ctx)
	if err != nil {
		return licenceInfo{}, err
	}
	return licenceInfo{Notices: st.Notices, Hub: &hubInfo{URL: st.URL, Seq: st.Seq, Generated: st.Generated, Applied: st.Applied}}, nil
}
