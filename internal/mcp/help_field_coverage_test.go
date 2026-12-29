package mcp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// jsonFieldNames returns the JSON names of v's struct fields, in
// declaration order. Fields tagged "-" or untagged are skipped.
func jsonFieldNames(t *testing.T, v any) []string {
	t.Helper()
	rt := reflect.TypeOf(v)
	if rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	if rt.Kind() != reflect.Struct {
		t.Fatalf("jsonFieldNames: %s is not a struct", rt)
	}
	var names []string
	for i := 0; i < rt.NumField(); i++ {
		tag := rt.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// jsonFieldName returns the JSON name of the named Go field of v.
func jsonFieldName(t *testing.T, v any, goField string) string {
	t.Helper()
	rt := reflect.TypeOf(v)
	f, ok := rt.FieldByName(goField)
	if !ok {
		t.Fatalf("%s has no field %s", rt, goField)
	}
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" {
		t.Fatalf("%s.%s has no json name", rt, goField)
	}
	return name
}

// helpDoc returns the embedded help document for topic.
func helpDoc(t *testing.T, topic string) string {
	t.Helper()
	doc, err := DocsDocument(topic)
	if err != nil {
		t.Fatalf("DocsDocument(%q): %v", topic, err)
	}
	return doc
}

// assertDocumentsNames fails for every name not written as `name` in the
// topic's document.
func assertDocumentsNames(t *testing.T, topic, what string, names []string) {
	t.Helper()
	doc := helpDoc(t, topic)
	for _, n := range names {
		if !strings.Contains(doc, "`"+n+"`") {
			t.Errorf("docs topic %q does not document %s field `%s`", topic, what, n)
		}
	}
}

// TestHelpQuery_DocumentsConnInfoFields: every field query returns in a
// flow's conn_info is named in the query help.
func TestHelpQuery_DocumentsConnInfoFields(t *testing.T) {
	assertDocumentsNames(t, "query", "conn_info", jsonFieldNames(t, connInfoResult{}))
}

// TestHelpQuery_DocumentsStatusFields: the status resource's listeners[],
// h1_upstream and h2_upstream fields, and every counter inside them, are
// named in the query help.
func TestHelpQuery_DocumentsStatusFields(t *testing.T) {
	assertDocumentsNames(t, "query", "status", []string{
		jsonFieldName(t, queryStatusResult{}, "Listeners"),
		jsonFieldName(t, queryStatusResult{}, "H1Upstream"),
		jsonFieldName(t, queryStatusResult{}, "H2Upstream"),
	})
	assertDocumentsNames(t, "query", "status listeners[]", jsonFieldNames(t, queryListenerStatusEntry{}))
	assertDocumentsNames(t, "query", "status h1_upstream", jsonFieldNames(t, proxybuild.H1UpstreamMetricsSnapshot{}))
	assertDocumentsNames(t, "query", "status h2_upstream", jsonFieldNames(t, proxybuild.H2UpstreamMetricsSnapshot{}))
}

// TestHelp_DocumentsInterceptQueueResult: the intercept_queue object
// returned by configure and by query config is described in both topics.
func TestHelp_DocumentsInterceptQueueResult(t *testing.T) {
	names := jsonFieldNames(t, configureInterceptQueueResult{})
	assertDocumentsNames(t, "query", "config intercept_queue", names)
	assertDocumentsNames(t, "configure", "result intercept_queue", names)
}

// TestHelpConfigure_DocumentsUpstreamProxyResult: the rotation fields
// configure returns are named in the configure help.
func TestHelpConfigure_DocumentsUpstreamProxyResult(t *testing.T) {
	assertDocumentsNames(t, "configure", "result", []string{
		jsonFieldName(t, configureResult{}, "UpstreamProxyTemplate"),
		jsonFieldName(t, configureResult{}, "UpstreamProxyRotationPolicy"),
	})
}

// TestHelp_DocumentsRotationPolicies: every rotation policy the connector
// supports is accepted by the config validator and documented for both
// tools that take upstream_proxy.
func TestHelp_DocumentsRotationPolicies(t *testing.T) {
	policies := []connector.RotationPolicy{
		connector.RotationPerRequest,
		connector.RotationPerConnection,
		connector.RotationPerTargetHost,
		connector.RotationSticky,
	}
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		if !p.IsValid() {
			t.Errorf("connector.RotationPolicy(%q).IsValid() = false", p)
		}
		if err := (&config.UpstreamProxyRotation{Policy: string(p)}).Validate(); err != nil {
			t.Errorf("config rotation policy %q rejected: %v", p, err)
		}
		names = append(names, string(p))
	}
	assertDocumentsNames(t, "proxy_start", "upstream_proxy rotation.policy", names)
	assertDocumentsNames(t, "configure", "upstream_proxy rotation.policy", names)
}
