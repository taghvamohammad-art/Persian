package pvcore

import (
	"encoding/json"
	"testing"
)

func TestServersOfGroup(t *testing.T) {
	all := []json.RawMessage{
		json.RawMessage(`{"name":"de1"}`),
		json.RawMessage(`{"name":"r12","group":"g6a306d285ca949c3"}`),
		json.RawMessage(`{"name":"r7","group":"gaaaa"}`),
	}
	names := func(l []json.RawMessage) (out []string) {
		for _, s := range l {
			var e struct{ Name string }
			json.Unmarshal(s, &e)
			out = append(out, e.Name)
		}
		return
	}
	if got := names(ServersOfGroup(all, "")); len(got) != 1 || got[0] != "de1" {
		t.Fatalf("shared: %v", got)
	}
	if got := names(ServersOfGroup(all, "g6a306d285ca949c3")); len(got) != 1 || got[0] != "r12" {
		t.Fatalf("own: %v", got)
	}
	if got := ServersOfGroup(all, "gnone"); len(got) != 0 {
		t.Fatalf("none: %v", got)
	}
}
