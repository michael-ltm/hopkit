package config

import (
	"sort"
	"strings"
	"unicode"
)

// ServerMatch is one intent-based inventory match. Score is only meaningful
// relative to other results from the same query.
type ServerMatch struct {
	Alias     string
	Server    *Server
	Score     int
	MatchedOn []string
	// UnmatchedTerms lists query words this server did not match. It is set
	// only on partial results, returned when no server matches every word.
	UnmatchedTerms []string
}

type searchField struct {
	name   string
	value  string
	weight int
}

// SearchServers matches every query term across AI-safe discovery metadata. It
// deliberately excludes Notes, which are local/private operational text. All
// terms must match somewhere, which keeps AI lookups such as
// "windows dynamic-debug" precise even in large inventories.
func SearchServers(servers map[string]*Server, query string) []ServerMatch {
	terms := searchTerms(query)
	if len(terms) == 0 {
		return nil
	}

	matches := make([]ServerMatch, 0)
	// Servers matching only some words, kept in case none matches all of them:
	// one stray word ("prod-7w new-tg") should not hide the obvious server.
	partial := make([]ServerMatch, 0)
	partialHits := map[string]int{}
	for alias, server := range servers {
		if server == nil {
			continue
		}
		fields := []searchField{
			{name: "alias", value: alias, weight: 100},
			{name: "label", value: server.Label, weight: 80},
			{name: "description", value: server.Description, weight: 60},
			{name: "platform", value: server.Platform, weight: 55},
			{name: "tags", value: strings.Join(server.Tags, " "), weight: 50},
			{name: "group", value: server.Group, weight: 40},
			{name: "user", value: server.User, weight: 20},
			{name: "host", value: server.Host, weight: 10},
		}

		normalized := make([]string, len(fields))
		for index, field := range fields {
			normalized[index] = normalizeSearchText(field.value)
		}

		score := 0
		matchedFields := map[string]bool{}
		var unmatched []string
		for _, term := range terms {
			termMatched := false
			for index, field := range fields {
				if normalized[index] == "" || !strings.Contains(normalized[index], term) {
					continue
				}
				termMatched = true
				score += field.weight
				matchedFields[field.name] = true
			}
			if !termMatched {
				unmatched = append(unmatched, term)
			}
		}
		if len(unmatched) == len(terms) {
			continue
		}

		normalizedQuery := normalizeSearchText(query)
		if normalized[0] == normalizedQuery {
			score += 200
		}
		matchedOn := make([]string, 0, len(matchedFields))
		for _, field := range fields {
			if matchedFields[field.name] {
				matchedOn = append(matchedOn, field.name)
			}
		}
		match := ServerMatch{Alias: alias, Server: server, Score: score, MatchedOn: matchedOn}
		if len(unmatched) > 0 {
			match.UnmatchedTerms = unmatched
			partial = append(partial, match)
			partialHits[alias] = len(terms) - len(unmatched)
			continue
		}
		matches = append(matches, match)
	}

	if len(matches) == 0 {
		matches = partial
	}
	sort.Slice(matches, func(i, j int) bool {
		if hi, hj := partialHits[matches[i].Alias], partialHits[matches[j].Alias]; hi != hj {
			return hi > hj
		}
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		return matches[i].Alias < matches[j].Alias
	})
	return matches
}

func searchTerms(query string) []string {
	return strings.Fields(normalizeSearchText(query))
}

func normalizeSearchText(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;|/\\:_()[]{}", r)
	}), " ")
}
