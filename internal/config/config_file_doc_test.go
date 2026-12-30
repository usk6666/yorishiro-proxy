package config

import (
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/docs/help"
)

// These tests check docs/help/config-file.md against ProxyConfig, the only
// type the -config file decodes into (mcpserver.loadConfigFileSource).

// polymorphicConfigKeys are keys whose Go fields are `json:"-"` and that
// ProxyConfig.UnmarshalJSON decodes by hand, with the type of the object form.
var polymorphicConfigKeys = map[string]reflect.Type{"upstream_proxy": reflect.TypeOf(UpstreamProxyConfig{})}

// jsonDashFields lists every `json:"-"` ProxyConfig field, so a new one forces
// a decision (add it here, and to polymorphicConfigKeys if decoded by hand).
var jsonDashFields = map[string]bool{"UpstreamProxy": true, "UpstreamProxyStruct": true}

// delegatedConfigKeys maps a key to the topic that documents the keys under
// it; config-file.md links there instead of copying the table.
var delegatedConfigKeys = map[string]string{"plugins[]": "plugins.md", "flow_sink": "manage.md"}

// undocumentedConfigKeys are keys deliberately left out of the docs.
var undocumentedConfigKeys = map[string]string{
	"plugins[].protocol": "removed in RFC-001; decoded only so Validate can reject it",
	"plugins[].hooks":    "removed in RFC-001; decoded only so Validate can reject it",
}

// configSchema maps every path ("a.b", "m.*.k", "s[].k"; "" = root) to the
// kind the JSON walk descends by: Struct, Map, Slice, or Invalid for a leaf.
func configSchema(t *testing.T) map[string]reflect.Kind {
	t.Helper()
	root := reflect.TypeOf(ProxyConfig{})
	for i := 0; i < root.NumField(); i++ {
		if f := root.Field(i); f.Tag.Get("json") == "-" && !jsonDashFields[f.Name] {
			t.Errorf("ProxyConfig.%s is json:\"-\": add it to jsonDashFields (and polymorphicConfigKeys if decoded by hand)", f.Name)
		}
	}
	schema := map[string]reflect.Kind{}
	addConfigNode(root, "", schema)
	for key, typ := range polymorphicConfigKeys {
		addConfigNode(typ, key, schema)
	}
	return schema
}

func addConfigNode(t reflect.Type, path string, schema map[string]reflect.Kind) {
	t = derefType(t)
	walked := t == reflect.TypeOf(ProxyConfig{}) || t == reflect.TypeOf(UpstreamProxyConfig{})
	leaf := t == reflect.TypeOf(json.RawMessage(nil)) ||
		(!walked && reflect.PointerTo(t).Implements(reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()))
	schema[path] = reflect.Invalid
	switch {
	case leaf:
	case t.Kind() == reflect.Struct:
		schema[path] = reflect.Struct
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			addConfigNode(f.Type, strings.TrimPrefix(path+"."+name, "."), schema)
		}
	case t.Kind() == reflect.Map && derefType(t.Elem()).Kind() == reflect.Struct:
		schema[path] = reflect.Map
		addConfigNode(t.Elem(), path+".*", schema)
	case t.Kind() == reflect.Slice && derefType(t.Elem()).Kind() == reflect.Struct:
		schema[path] = reflect.Slice
		addConfigNode(t.Elem(), path+"[]", schema)
	}
}

func derefType(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// walkConfigJSON marks each schema path v uses in seen and returns the keys
// the schema does not know.
func walkConfigJSON(v any, path string, schema map[string]reflect.Kind, seen map[string]bool) (unknown []string) {
	obj, _ := v.(map[string]any)
	arr, _ := v.([]any)
	switch schema[path] {
	case reflect.Struct:
		for k, child := range obj {
			p := strings.TrimPrefix(path+"."+k, ".")
			if _, ok := schema[p]; !ok {
				unknown = append(unknown, p)
				continue
			}
			seen[p] = true
			unknown = append(unknown, walkConfigJSON(child, p, schema, seen)...)
		}
	case reflect.Map:
		for _, child := range obj {
			unknown = append(unknown, walkConfigJSON(child, path+".*", schema, seen)...)
		}
	case reflect.Slice:
		for _, child := range arr {
			unknown = append(unknown, walkConfigJSON(child, path+"[]", schema, seen)...)
		}
	}
	return unknown
}

var (
	backtickRE = regexp.MustCompile("`([^`]+)`")
	keyNameRE  = regexp.MustCompile(`[a-z0-9_]+`)
)

// configDocParts returns a topic's ```json blocks and the backticked names
// in its headings and in its tables' first cells (prose does not count).
// Each name is also recorded as "parent.name" for every backticked name in
// the headings above it, so a nested key is matched only inside the section
// of its parent.
func configDocParts(doc string) (blocks []string, names map[string]bool) {
	names = map[string]bool{}
	var block *strings.Builder
	inFence := false
	var headings []string // headings[i]: the open heading of level i+1
	for _, line := range strings.Split(doc, "\n") {
		s := strings.TrimSpace(line)
		cells := strings.Split(s, "|")
		switch {
		case strings.HasPrefix(s, "```"):
			if inFence && block != nil {
				blocks = append(blocks, block.String())
			}
			block = nil
			if !inFence && s == "```json" {
				block = &strings.Builder{}
			}
			inFence = !inFence
		case inFence && block != nil:
			block.WriteString(line + "\n")
		case !inFence && (strings.HasPrefix(s, "#") || (strings.HasPrefix(s, "|") && len(cells) > 2)):
			if strings.HasPrefix(s, "|") {
				s = cells[1]
			} else {
				level := len(s) - len(strings.TrimLeft(s, "#"))
				headings = headings[:min(level-1, len(headings))]
				for len(headings) < level-1 {
					headings = append(headings, "")
				}
				headings = append(headings, s)
			}
			for _, m := range backtickRE.FindAllStringSubmatch(s, -1) {
				names[m[1]] = true
				for _, h := range headings {
					for _, p := range backtickRE.FindAllStringSubmatch(h, -1) {
						if p[1] != m[1] {
							names[p[1]+"."+m[1]] = true
						}
					}
				}
			}
		}
	}
	return blocks, names
}

func readHelpTopic(t *testing.T, name string) string {
	t.Helper()
	b, err := help.FS.ReadFile(name)
	if err != nil {
		t.Fatalf("read help topic %s: %v", name, err)
	}
	return string(b)
}

func TestConfigFileDoc_KeysMatchProxyConfig(t *testing.T) {
	schema := configSchema(t)
	blocks, names := configDocParts(readHelpTopic(t, "config-file.md"))
	seen := map[string]bool{}
	configBlocks, policyBlocks := 0, 0
	for i, block := range blocks {
		var v map[string]any
		if err := json.Unmarshal([]byte(block), &v); err != nil {
			t.Errorf("json block %d does not decode as an object: %v\n%s", i, err, block)
			continue
		}
		unknown, rootUnknown := walkConfigJSON(v, "", schema, seen), 0
		for _, p := range unknown {
			if !strings.ContainsAny(p, ".[") {
				rootUnknown++
			}
		}
		var err error
		if rootUnknown > 0 && rootUnknown == len(v) { // the -target-policy-file example
			if _, err = ParsePolicyFile("config-file.md", []byte(block)); err == nil {
				policyBlocks++
			}
		} else {
			for _, p := range unknown {
				t.Errorf("json block %d uses %q, which ProxyConfig does not decode", i, p)
			}
			var cfg *ProxyConfig
			if cfg, err = ParseFile("config-file.md", []byte(block)); err == nil {
				if err = ValidateProtocolLimits(cfg); err == nil {
					err = cfg.Validate()
				}
			}
			configBlocks++
		}
		if err != nil {
			t.Errorf("json block %d fails the -config (or -target-policy-file) load: %v\n%s", i, err, block)
		}
	}

	var missing []string
	keys := 0
	for path := range schema {
		if path == "" || strings.HasSuffix(path, "*") || strings.HasSuffix(path, "]") {
			continue // the root, a map value or a slice element: not a key
		}
		keys++
		segs := keyNameRE.FindAllString(path, -1)
		leaf, dotted := segs[len(segs)-1], ""
		if len(segs) > 1 {
			dotted = segs[len(segs)-2] + "." + leaf
		}
		// A bare leaf name counts only for a root key; a nested key needs
		// "parent.leaf", written out or implied by the section heading.
		if _, skip := undocumentedConfigKeys[path]; skip || seen[path] || (dotted == "" && names[leaf]) || names[dotted] {
			continue
		}
		where := "config-file.md"
		for prefix, topic := range delegatedConfigKeys {
			if strings.HasPrefix(path, prefix+".") {
				where = topic + " (delegated)"
				if doc := readHelpTopic(t, topic); strings.Contains(doc, "`"+leaf+"`") || strings.Contains(doc, `"`+leaf+`"`) {
					where = ""
				}
			}
		}
		if where != "" {
			missing = append(missing, path+": not documented in "+where)
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("config key %s (document it, delegate it, or list it in undocumentedConfigKeys with a reason)", m)
	}
	// Non-vacuity: the walk and the block parser really saw the corpus.
	if keys < 90 || configBlocks < 18 || policyBlocks != 1 {
		t.Errorf("walked %d keys, %d config blocks, %d policy blocks; want >= 90, >= 18, 1", keys, configBlocks, policyBlocks)
	}
}

func TestConfigFileDoc_ExclusionsAreLive(t *testing.T) {
	schema := configSchema(t)
	for path, reason := range undocumentedConfigKeys {
		if _, ok := schema[path]; !ok || reason == "" {
			t.Errorf("undocumentedConfigKeys[%q]: key no longer exists or has no reason", path)
		}
	}
	for prefix, topic := range delegatedConfigKeys {
		if _, ok := schema[prefix]; !ok {
			t.Errorf("delegatedConfigKeys[%q]: key no longer exists", prefix)
		}
		readHelpTopic(t, topic)
	}
	if _, ok := schema["upstream_proxy.rotation.policy"]; !ok {
		t.Errorf("schema walk did not reach upstream_proxy's object form")
	}
	cfg, err := ParseFile("probe", []byte(`{"upstream_proxy":{"url":"http://x:1"}}`))
	if err != nil || cfg.UpstreamProxyStruct == nil || cfg.UpstreamProxyStruct.URL != "http://x:1" {
		t.Errorf("upstream_proxy object did not reach UpstreamProxyStruct: %+v, %v", cfg, err)
	}
}
