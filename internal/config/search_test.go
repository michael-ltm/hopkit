package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSearchServersRanksIntentMetadata(t *testing.T) {
	servers := map[string]*Server{
		"pc-e5": {
			Description: "Windows x64 reverse engineering lab with CDB",
			Tags:        []string{"windows", "dynamic-debug", "cdb"},
		},
		"prod-web": {
			Description: "Linux production web server",
			Tags:        []string{"linux", "production"},
		},
	}

	matches := SearchServers(servers, "windows dynamic-debug")
	require.Len(t, matches, 1)
	require.Equal(t, "pc-e5", matches[0].Alias)
	require.Contains(t, matches[0].MatchedOn, "description")
	require.Contains(t, matches[0].MatchedOn, "tags")
}

func TestSearchServersPrefersServersMatchingEveryTerm(t *testing.T) {
	servers := map[string]*Server{
		"windows-only": {Tags: []string{"windows"}},
		"windows-ida":  {Tags: []string{"windows", "ida"}},
	}
	matches := SearchServers(servers, "windows ida")
	require.Len(t, matches, 1)
	require.Equal(t, "windows-ida", matches[0].Alias)
	require.Empty(t, matches[0].UnmatchedTerms)
}

func TestSearchServersFallsBackToPartialMatches(t *testing.T) {
	servers := map[string]*Server{
		"prod-7w":   {Description: "prod-7w via Tailscale"},
		"prod-go":   {},
		"unrelated": {Description: "home router"},
	}
	// "new-tg" appears nowhere: the alias match must still be found.
	matches := SearchServers(servers, "prod-7w new-tg")
	require.NotEmpty(t, matches)
	require.Equal(t, "prod-7w", matches[0].Alias)
	require.Equal(t, []string{"new-tg"}, matches[0].UnmatchedTerms)
	for _, m := range matches {
		require.NotEqual(t, "unrelated", m.Alias)
	}
	require.Empty(t, SearchServers(servers, "nothing-like-this"))
}

func TestLegacyNotesRemainLocalDescriptionOnly(t *testing.T) {
	servers := map[string]*Server{
		"legacy": {Notes: "macOS signing and iOS debug host"},
	}
	require.Empty(t, SearchServers(servers, "ios debug"), "private notes must not participate in AI discovery")
	require.Equal(t, "macOS signing and iOS debug host", EffectiveDescription(servers["legacy"]))
}

func TestValidateServerMetadataBounds(t *testing.T) {
	require.NoError(t, ValidateServerMetadataBounds("lab", "Windows lab", []string{"windows"}, "reverse", "private local note"))
	require.Error(t, ValidateServerMetadataBounds("lab", "Windows lab", make([]string, MaxTags+1), "reverse", ""))
	require.Error(t, ValidateServerMetadataBounds("lab", "Windows lab", []string{strings.Repeat("x", MaxTagRunes+1)}, "reverse", ""))
}

func TestValidateDescription(t *testing.T) {
	require.NoError(t, ValidateDescription("Windows reverse lab"))
	require.Error(t, ValidateDescription("line one\nline two"))
}
