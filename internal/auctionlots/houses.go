package auctionlots

// House is one auction house's seller.
type House struct {
	// Source is the house's name in the newspaper's tables ("fanatics").
	Source string
	// Name is the seller's name on the site.
	Name string
	// Shorthand is the seller's shorthand, and so its key in the store index.
	Shorthand string
}

// Houses are the houses a seller can be built for, by newspaper source name;
// the live setting, the job and its tests follow from it. No two may share a
// shorthand, in any case, nor take a store's.
func Houses() map[string]House {
	return map[string]House{
		"fanatics": {Source: "fanatics", Name: "Fanatics Collect", Shorthand: "FCAuction"},
		"goldin":   {Source: "goldin", Name: "Goldin", Shorthand: "GDAuction"},
		"alt":      {Source: "alt", Name: "Alt", Shorthand: "ALTAuction"},
	}
}
