package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestString_RedactsEverywhere(t *testing.T) {
	s := New("hunter2")

	require.Equal(t, "hunter2", s.Value())
	require.Equal(t, "[REDACTED]", s.String())
	require.Equal(t, "[REDACTED]", fmt.Sprintf("%v", s))

	encoded, err := json.Marshal(s)
	require.NoError(t, err)
	require.Equal(t, `"[REDACTED]"`, string(encoded))

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("login", "password", s)
	require.NotContains(t, buf.String(), "hunter2")
}

func TestString_UnmarshalJSON(t *testing.T) {
	var req struct {
		Password String `json:"password"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"password":"hunter2"}`), &req))
	require.Equal(t, "hunter2", req.Password.Value())

	require.Error(t, json.Unmarshal([]byte(`{"password":42}`), &req))
}
