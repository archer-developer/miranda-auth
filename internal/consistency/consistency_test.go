package consistency

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnknownUsernames_SortedDistinctAcrossLists(t *testing.T) {
	known := func(name string) bool { return name == "alice" || name == "bob" }

	got := UnknownUsernames(known,
		[]string{"alice", "ghost", "zed"},
		[]string{"ghost", "bob"},
	)
	require.Equal(t, []string{"ghost", "zed"}, got)
}

func TestUnknownUsernames_NoneUnknown(t *testing.T) {
	require.Empty(t, UnknownUsernames(func(string) bool { return true }, []string{"alice"}))
}
