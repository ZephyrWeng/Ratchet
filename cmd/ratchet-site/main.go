// Command ratchet-site serves the website and discovers tools on the configured MCP.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type catalog struct {
	Endpoint string              `json:"endpoint"`
	Server   *mcp.Implementation `json:"server,omitempty"`
	Protocol string              `json:"protocol,omitempty"`
	Tools    []*mcp.Tool         `json:"tools"`
	Error    string              `json:"error,omitempty"`
}

func discover(ctx context.Context, endpoint string) (*mcp.InitializeResult, []*mcp.Tool, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "ratchet-site", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
	}, nil)
	if err != nil {
		return nil, nil, err
	}
	defer session.Close()

	result := session.InitializeResult()
	tools := []*mcp.Tool{}
	if result.Capabilities != nil && result.Capabilities.Tools != nil {
		for tool, err := range session.Tools(ctx, nil) {
			if err != nil {
				return nil, nil, err
			}
			tools = append(tools, tool)
		}
	}
	return result, tools, nil
}

func main() {
	addr := flag.String("http", "127.0.0.1:4173", "website listen address")
	upstream := flag.String("mcp", "http://127.0.0.1:8765/", "Ratchet Streamable HTTP endpoint to query")
	public := flag.String("public-mcp", "", "client-facing MCP URL or absolute path; defaults to -mcp")
	dir := flag.String("site", "site", "directory containing the website")
	flag.Parse()

	target, err := url.Parse(*upstream)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		log.Fatal("-mcp requires an HTTP or HTTPS URL")
	}
	if *public == "" {
		*public = *upstream
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tools", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		response := catalog{Endpoint: *public}
		status := http.StatusOK
		info, tools, err := discover(ctx, *upstream)
		if err != nil {
			log.Printf("MCP discovery: %v", err)
			response.Error = "暂时无法读取 MCP 工具列表"
			status = http.StatusBadGateway
		} else {
			response.Server, response.Protocol, response.Tools = info.ServerInfo, info.ProtocolVersion, tools
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("write catalog: %v", err)
		}
	})
	mux.Handle("GET /", http.FileServer(http.Dir(*dir)))
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Ratchet website listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
