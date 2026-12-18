package offline

import "testing"

func TestFingerprintOrderIndependent(t *testing.T) {
	var a, b Fingerprint
	a.Add("u1", "CK", "NM", 99, 5)
	a.Add("u2", "SCG", "SP", 80, 1)
	b.Add("u2", "SCG", "SP", 80, 1)
	b.Add("u1", "CK", "NM", 99, 5)
	if a.Sum() != b.Sum() {
		t.Error("insertion order changed the fingerprint")
	}
}

func TestFingerprintSensitive(t *testing.T) {
	// The base is one row and a pair of identical ones, as a marketplace
	// lists two copies from different sellers at the same price
	type row struct {
		uuid, store, tag string
		cents            uint64
		qty              int
	}
	one := row{"u1", "CK", "NM", 99, 5}
	pair := row{"u3", "CT", "NM", 100, 1}
	sum := func(rows ...row) uint64 {
		var f Fingerprint
		for _, r := range rows {
			f.Add(r.uuid, r.store, r.tag, r.cents, r.qty)
		}
		return f.Sum()
	}
	ref := sum(one, pair, pair)
	cases := map[string][]row{
		"duplicate":        {one, one, pair, pair},
		"price":            {{"u1", "CK", "NM", 100, 5}, pair, pair},
		"qty":              {{"u1", "CK", "NM", 99, 6}, pair, pair},
		"tag":              {{"u1", "CK", "SP", 99, 5}, pair, pair},
		"store":            {{"u1", "TCG", "NM", 99, 5}, pair, pair},
		"uuid":             {{"u2", "CK", "NM", 99, 5}, pair, pair},
		"pair moved":       {one, {"u3", "CT", "NM", 120, 1}, {"u3", "CT", "NM", 120, 1}},
		"pair dropped":     {one},
		"pair's copy gone": {one, pair},
	}
	for name, rows := range cases {
		if sum(rows...) == ref {
			t.Errorf("%s did not change the fingerprint", name)
		}
	}
}

func TestFingerprintFieldBoundaries(t *testing.T) {
	var a, b Fingerprint
	a.Add("u1x", "CK", "NM", 99, 5)
	b.Add("u1", "xCK", "NM", 99, 5)
	if a.Sum() == b.Sum() {
		t.Error("field boundary collision")
	}
}
