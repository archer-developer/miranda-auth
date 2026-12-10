package main

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewHTTPServer_SetsTimeouts(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	require.Equal(t, "127.0.0.1:0", srv.Addr)
	require.Equal(t, readHeaderTimeout, srv.ReadHeaderTimeout)
	require.Equal(t, 30*time.Second, srv.ReadTimeout)
	require.Equal(t, 2*time.Minute, srv.IdleTimeout)
}

// A handler that never returns makes Shutdown time out; shutdownServer
// must then force-close the connection instead of leaving it open.
func TestShutdownServer_ClosesWhenShutdownTimesOut(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	entered := make(chan struct{})
	srv := newHTTPServer("", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(ln) }()

	reqErr := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err == nil {
			_ = resp.Body.Close()
		}
		reqErr <- err
	}()
	<-entered

	require.Error(t, shutdownServer(srv, 50*time.Millisecond))
	select {
	case err := <-reqErr:
		require.Error(t, err, "the in-flight connection is force-closed")
	case <-time.After(2 * time.Second):
		t.Fatal("connection still open after shutdownServer returned")
	}
}
