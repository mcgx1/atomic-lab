package campaign

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// TagRequirement is one --tag filter. Without a value it only requires the
// label key to exist; with a value the label must match exactly.
type TagRequirement struct {
	Key      string
	Value    string
	HasValue bool
}

// AgentFilter selects online agents. Empty fields mean no restriction. Values
// within one field are ORed; different fields are ANDed.
type AgentFilter struct {
	AgentIDs []string
	Prefixes []string
	Arches   []string
	Tags     []TagRequirement
	Max      int
}

func ParseTagFilters(raw []string) ([]TagRequirement, error) {
	out := make([]TagRequirement, 0, len(raw))
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("campaign: empty --tag value")
		}
		if key, value, ok := strings.Cut(entry, "="); ok {
			key = strings.TrimSpace(key)
			value = strings.TrimSpace(value)
			if key == "" {
				return nil, fmt.Errorf("campaign: invalid tag %q: empty key", entry)
			}
			out = append(out, TagRequirement{Key: key, Value: value, HasValue: true})
		} else {
			out = append(out, TagRequirement{Key: entry})
		}
	}
	return out, nil
}

func stringifyLabel(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return ""
	case float64:
		return fmt.Sprintf("%v", x)
	default:
		return fmt.Sprint(x)
	}
}

func parseLabelObject(raw json.RawMessage, dst map[string]string) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		for k, v := range obj {
			dst[k] = stringifyLabel(v)
		}
		return true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if err := json.Unmarshal([]byte(s), &obj); err == nil {
			for k, v := range obj {
				dst[k] = stringifyLabel(v)
			}
			return true
		}
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		for _, item := range arr {
			dst[item] = "true"
		}
		return true
	}
	return false
}

// LabelMap returns the agent's labels/tags as string key/value pairs. It
// tolerates labels encoded as an object, a JSON string containing an object,
// or a tag array. Missing/unsupported labels simply yield an empty map.
func (a Agent) LabelMap() map[string]string {
	out := make(map[string]string)
	parseLabelObject(a.Labels, out)
	parseLabelObject(a.Tags, out)
	return out
}

func containsFold(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

// SelectAgents filters to online agents, applies exact ID/prefix/arch/tag
// filters, sorts by AgentID for deterministic plans, and finally truncates to
// Max (0 means all matches). Duplicate AgentIDs are removed.
func SelectAgents(agents []Agent, f AgentFilter) ([]Agent, error) {
	if f.Max < 0 {
		return nil, errors.New("campaign: max agents cannot be negative")
	}
	for _, prefix := range f.Prefixes {
		if strings.TrimSpace(prefix) == "" {
			return nil, errors.New("campaign: empty agent-id prefix")
		}
	}
	out := make([]Agent, 0, len(agents))
	seen := make(map[string]bool, len(agents))
	for _, a := range agents {
		if a.AgentID == "" || seen[a.AgentID] {
			continue
		}
		if !a.Online {
			continue
		}
		if len(f.AgentIDs) > 0 && !containsFold(f.AgentIDs, a.AgentID) {
			continue
		}
		if len(f.Prefixes) > 0 {
			matched := false
			for _, prefix := range f.Prefixes {
				if strings.HasPrefix(a.AgentID, prefix) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(f.Arches) > 0 && !containsFold(f.Arches, a.Arch) {
			continue
		}
		if len(f.Tags) > 0 {
			labels := a.LabelMap()
			ok := true
			for _, tag := range f.Tags {
				value, present := labels[tag.Key]
				if !present || (tag.HasValue && value != tag.Value) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		seen[a.AgentID] = true
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentID < out[j].AgentID })
	if f.Max > 0 && len(out) > f.Max {
		out = out[:f.Max]
	}
	return out, nil
}
