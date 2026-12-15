package cverecord

import "testing"

func TestAffectedStatus(t *testing.T) {
	rec, err := Parse([]byte(`{"cveMetadata": {"cveId": "CVE-2024-3094", "state": "PUBLISHED"},
		"containers": {"cna": {"affected": [
			{"packageName": "xz", "defaultStatus": "unaffected", "versions": [{"version": "5.6.0", "status": "affected"}]},
			{"vendor": "Red Hat", "product": "RHEL 9", "packageName": "xz", "defaultStatus": "unaffected"},
			{"vendor": "Red Hat", "product": "RHEL 9", "packageName": "xz-libs", "defaultStatus": "unaffected"},
			{"vendor": "Red Hat", "product": "RHEL 8", "packageName": "a", "defaultStatus": "unaffected"},
			{"vendor": "Red Hat", "product": "RHEL 8", "packageName": "b", "defaultStatus": "affected",
				"versions": [{"version": "1.2", "status": "unaffected"}]},
			{"vendor": "V", "product": "firefox", "versions": [{"version": "153.6", "status": "unaffected", "lessThanOrEqual": "153.*"}, {"version": "159", "status": "unaffected", "lessThanOrEqual": "*"}]},
			{"vendor": "V", "product": "fixed in 7.3", "defaultStatus": "unaffected", "versions": [{"version": "7.3.0", "status": "unaffected"}]},
			{"vendor": "V", "product": "zero to all", "defaultStatus": "unknown", "versions": [{"version": "0", "status": "unaffected", "lessThan": "*"}]},
			{"vendor": "V", "product": "all", "defaultStatus": "unaffected", "versions": [{"version": "All", "status": "unaffected"}]},
			{"vendor": "V", "product": "zero, unsaid", "versions": [{"version": "0", "status": "unaffected"}]},
			{"vendor": "V", "product": "changes", "defaultStatus": "unaffected",
				"versions": [{"version": "3", "status": "unaffected", "changes": [{"at": "3.1", "status": "affected"}]}]},
			{"vendor": "V", "product": "not sure", "versions": [{"version": "1", "status": "unknown"}]},
			{"vendor": "V", "product": "old style"},
			{"vendor": "V", "product": "n/a", "packageName": "@v/pkg"},
			{"vendor": "V", "product": "n/a"}
		]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	d := Derive(rec, nil)
	var got, not string
	for _, a := range d.Affected {
		got += a.Vendor + "/" + a.Product + ";"
	}
	for _, p := range d.NotAffected {
		not += p.Vendor + "/" + p.Product + ";"
	}
	if want := "/xz;red hat/rhel 8;v/firefox;v/fixed in 7.3;v/zero, unsaid;v/changes;v/not sure;v/old style;v/@v/pkg;"; got != want {
		t.Errorf("affected = %s\nwant %s", got, want)
	}
	if want := "red hat/rhel 9;v/zero to all;v/all;"; not != want {
		t.Errorf("not affected = %s, want %s", not, want)
	}
}
