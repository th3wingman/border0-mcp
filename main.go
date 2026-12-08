// Command border0-mcp is an MCP server for the Border0 API. It is read-only
// unless BORDER0_MCP_ENABLE_WRITES=true.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/th3wingman/border0-mcp/internal/b0api"
	"github.com/th3wingman/border0-mcp/internal/tools"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	token := os.Getenv("BORDER0_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "border0-mcp: BORDER0_TOKEN is required")
		os.Exit(1)
	}
	apiURL := getenv("BORDER0_API_URL", "https://api.border0.com/api/v1")
	addr := getenv("MCP_LISTEN_ADDR", ":8108")

	writes := os.Getenv("BORDER0_MCP_ENABLE_WRITES") == "true"

	srv := &http.Server{
		Addr:              addr,
		Handler:           newHandler(b0api.New(apiURL, token), tools.Config{EnableWrites: writes}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	slog.Info("border0-mcp listening", "addr", addr, "api_url", apiURL, "version", version, "writes_enabled", writes)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "border0-mcp: %v\n", err)
		os.Exit(1)
	}
}

// newHandler serves /mcp (Streamable HTTP, stateless) and /healthz. It does
// not check the Host or Origin headers: access is controlled by the network.
func newHandler(api tools.API, cfg tools.Config) http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "border0-mcp", Title: "Border0", Version: version}, nil)
	tools.Register(s, api, cfg)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		JSONResponse:               true,
		DisableLocalhostProtection: true,
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
