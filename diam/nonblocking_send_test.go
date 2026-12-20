package diam

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Notification channels may coalesce wake-ups. Reports and handshake callbacks
// may not disappear because a receiver is slow. Keep this list tied to the
// channel's purpose rather than source line numbers, which drift on edits.
func TestNonblockingSendsHaveDocumentedReason(t *testing.T) {
	allowed := map[string]string{
		"internal/observe/dispatcher.go:d.queue": "Lifecycle events are best effort. Count drops and report them when delivery resumes.",
		"server.go:c.idle":                       "Idle notification coalesces; the consumer reads the current activity state.",
		"sm/disconnect.go:waiter":                "Accepted Disconnect is one-shot; a buffered writer error already completes the waiter.",
		"sm/accepted_writer.go:waiter":           "The original DPR writer error wins; an existing buffered result already completes the one-shot waiter.",
		"peer/session.go:s.ingress":              "Queue overflow is reported and the connection closes.",
		"peer/session.go:s.writes":               "Queue overflow is returned to the writer for reporting and closure.",
		"peer/manager.go:m.callbackQ":            "Dropped peer events are explicitly logged before returning.",
		"peer/static_peer.go:a.removalWake":      "Removal wake-ups coalesce because the actor rechecks pending requests and handlers.",
		"peer/actor.go:a.stopSessionNotify":      "Session-stop wake-up coalesces; targeted sessions are already appended under stopSessionMu.",
	}
	seen := make(map[string]bool)
	files := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selection, ok := node.(*ast.SelectStmt)
			if !ok {
				return true
			}
			hasDefault := false
			for _, stmt := range selection.Body.List {
				if stmt.(*ast.CommClause).Comm == nil {
					hasDefault = true
				}
			}
			if !hasDefault {
				return true
			}
			for _, stmt := range selection.Body.List {
				send, ok := stmt.(*ast.CommClause).Comm.(*ast.SendStmt)
				if !ok {
					continue
				}
				var channel bytes.Buffer
				if err := printer.Fprint(&channel, files, send.Chan); err != nil {
					t.Error(err)
					continue
				}
				key := filepath.ToSlash(path) + ":" + channel.String()
				if reason, ok := allowed[key]; !ok || reason == "" {
					t.Errorf("%s: nonblocking send %s needs a documented reason", files.Position(send.Pos()), key)
				} else {
					seen[key] = true
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range allowed {
		if !seen[key] {
			t.Errorf("stale nonblocking send allow-list entry: %s", key)
		}
	}
}
