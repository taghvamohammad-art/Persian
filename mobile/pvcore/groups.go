package pvcore

import "encoding/json"

// ServersOfGroup: a reseller with a server of his own. Its entry in the
// config carries "group" (a hash of the reseller) and umstatus gives each of
// his users the same value: they use only servers of their group, everyone
// else only servers without one.
func ServersOfGroup(servers []json.RawMessage, group string) []json.RawMessage {
	var out []json.RawMessage
	for _, s := range servers {
		var e struct {
			Group string `json:"group"`
		}
		if json.Unmarshal(s, &e) == nil && e.Group == group {
			out = append(out, s)
		}
	}
	return out
}
