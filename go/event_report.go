package main

import "sort"

type reportEntry struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func reportTop(counts map[string]int) []reportEntry {
	rows := make([]reportEntry, 0, len(counts))
	for key, n := range counts {
		rows = append(rows, reportEntry{Key: key, Count: n})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count == rows[j].Count {
			return rows[i].Key < rows[j].Key
		}
		return rows[i].Count > rows[j].Count
	})
	return rows[:min(len(rows), 10)]
}

// eventReport uses one filtered snapshot for all dimensions, independent of the list page size.
func eventReport(events []Event) map[string]any {
	ips, uris, countries := map[string]int{}, map[string]int{}, map[string]int{}
	blocked, unknown := 0, 0
	for i := range events {
		e := &events[i]
		if e.IP != "" {
			ips[e.IP]++
		}
		if e.Path != "" {
			uris[cleanPathForGrouping(e.Path)]++
		}
		if e.Country == "" {
			unknown++
		} else {
			countries[e.Country]++
		}
		switch e.Action {
		case "block", "ban", "rate", "cc":
			blocked++
		}
	}
	return map[string]any{"total": len(events), "blocked": blocked, "unknown_country": unknown,
		"ips": reportTop(ips), "uris": reportTop(uris), "countries": reportTop(countries)}
}
