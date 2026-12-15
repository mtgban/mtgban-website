package alerts

import "strconv"

// OptimizeRow is one alert as a row of Upload: its card, the copies it
// notes or 1, its grade, and the price it waits for as the row's loaded
// price.
type OptimizeRow struct {
	CardID    string
	Quantity  int
	Condition string
	Price     string
}

// OptimizeRows are the side's alerts among views as rows of Upload. Two
// alerts on one card and grade watch the same copies, so the first listed
// gives the row.
func OptimizeRows(views []View, side Side) []OptimizeRow {
	var rows []OptimizeRow
	seen := map[[2]string]bool{}
	for _, view := range views {
		key := [2]string{view.CardID, view.Condition}
		if view.Side != side || seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, OptimizeRow{
			CardID:    view.CardID,
			Quantity:  max(view.Quantity, 1),
			Condition: view.Condition,
			Price:     strconv.FormatFloat(view.Target(), 'f', 2, 64),
		})
	}
	return rows
}

// DeepLink names what the alerts page was opened on, "" for the list.
func DeepLink(edit, card, remove string) string {
	switch {
	case edit != "":
		return "edit"
	case card != "":
		return "card"
	case remove != "":
		return "remove"
	}
	return ""
}

// Removing is the id of the listed alert remove names, 0 for none.
func Removing(views []View, remove string) int64 {
	id, err := strconv.ParseInt(remove, 10, 64)
	if err != nil {
		return 0
	}
	for _, view := range views {
		if view.ID == id {
			return id
		}
	}
	return 0
}
