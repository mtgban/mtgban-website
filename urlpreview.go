package main

import "github.com/mtgban/go-mtgban/matcher"

// URLPreviewVars are the PageVars fields a link unfurler reads off the page
// refusing it: an unfurler carries no signature, so that is the page it
// gets for any section behind a login.
type URLPreviewVars struct {
	RefusedPreview *RefusedPreview
}

// RefusedPreview is the link preview of a section the reader may not open.
type RefusedPreview struct {
	Title       string
	Description string
}

// refusedPreview is the preview of the registry's page at path, or nil.
func refusedPreview(path string) *RefusedPreview {
	for _, nav := range ExtraNavs {
		page, found := nav.pageAt(path)
		if !found {
			continue
		}
		preview := RefusedPreview{Title: "BAN " + page.Name, Description: page.Description}
		if Config().Game != DefaultGame {
			preview.Title += " - " + matcher.Title(string(Config().Game))
		}
		return &preview
	}
	return nil
}
