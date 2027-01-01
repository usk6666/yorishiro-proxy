package httpaggregator

import (
	"bytes"
	"context"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// USK-1438: under tls_fingerprint "none" (the default) the upstream request
// keeps the client's pseudo-header order, also after the structured fields
// were edited, and the recorded modified variant (EncodeWireBytes) is
// encoded in that same order.

func pseudoHeaderNames(fields []hpack.HeaderField) []string {
	var out []string
	for _, f := range fields {
		if len(f.Name) == 0 || f.Name[0] != ':' {
			break
		}
		out = append(out, f.Name)
	}
	return out
}

func equalNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// decodeEncodedHeaders reads the first HEADERS frame of an EncodeWireBytes
// result and returns its decoded fields.
func decodeEncodedHeaders(t *testing.T, wire []byte) []hpack.HeaderField {
	t.Helper()
	fr := xhttp2.NewFramer(nil, bytes.NewReader(wire))
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("read encoded frames: %v", err)
		}
		if mh, ok := f.(*xhttp2.MetaHeadersFrame); ok {
			return mh.Fields
		}
	}
}

// receiveClientRequest has the client-facing peer send a bodyless request
// with the given header block and returns the aggregated request envelope.
func receiveClientRequest(t *testing.T, fields ...hpack.HeaderField) *envelope.Envelope {
	t.Helper()
	srv := newServerSide(t)
	srv.peer.headers(t, 1, true, fields...)
	agg := Wrap(acceptStream(t, srv.l), RoleServer, nil, WrapOptions{})
	env, err := nextWithin(t, agg, 5*time.Second)
	if err != nil {
		t.Fatalf("server Next: %v", err)
	}
	return env
}

func TestRelay_NonePreservesClientPseudoOrderAfterEdit(t *testing.T) {
	want := []string{":path", ":method", ":authority", ":scheme"}
	for _, profile := range []string{"", "none"} {
		t.Run("profile="+profile, func(t *testing.T) {
			env := receiveClientRequest(t,
				hpack.HeaderField{Name: ":path", Value: "/orig"},
				hpack.HeaderField{Name: ":method", Value: "GET"},
				hpack.HeaderField{Name: ":authority", Value: "origin.test"},
				hpack.HeaderField{Name: ":scheme", Value: "https"},
				hpack.HeaderField{Name: "accept", Value: "*/*"},
			)

			// A Transform / intercept edit of the structured fields.
			msg := httpMsg(t, env)
			msg.Path = "/edited"
			msg.Headers = append(msg.Headers, envelope.KeyValue{Name: "x-added", Value: "1"})

			encoded, err := EncodeWireBytes(env)
			if err != nil {
				t.Fatalf("EncodeWireBytes: %v", err)
			}
			if got := pseudoHeaderNames(decodeEncodedHeaders(t, encoded)); !equalNames(got, want) {
				t.Errorf("EncodeWireBytes pseudo order = %v, want %v", got, want)
			}

			up := newClientSide(t, http2.WithH2Fingerprint(profile))
			ch, err := up.l.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			agg := Wrap(ch, RoleClient, nil, WrapOptions{})
			if err := agg.Send(context.Background(), env); err != nil {
				t.Fatalf("client Send: %v", err)
			}
			ev := up.peer.next(t, 1)
			if ev.kind != "headers" {
				t.Fatalf("upstream frame = %s, want headers", ev.kind)
			}
			if got := pseudoHeaderNames(ev.fields); !equalNames(got, want) {
				t.Errorf("upstream pseudo order = %v, want %v", got, want)
			}
			var path string
			for _, f := range ev.fields {
				if f.Name == ":path" {
					path = f.Value
				}
			}
			if path != "/edited" {
				t.Errorf("upstream :path = %q, want the edited /edited", path)
			}
		})
	}
}

// TestRelay_NoneWithoutClientOrderUsesFallback pins the fallback: a request
// that carries no client order (an HTTP/1.x client, resend, a synthetic
// producer) is sent :method :scheme :authority :path.
func TestRelay_NoneWithoutClientOrderUsesFallback(t *testing.T) {
	up := newClientSide(t, http2.WithH2Fingerprint("none"))
	ch, err := up.l.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	agg := Wrap(ch, RoleClient, nil, WrapOptions{})
	sendRequest(t, agg, "GET", "/x", "", nil)
	ev := up.peer.next(t, 1)
	want := []string{":method", ":scheme", ":authority", ":path"}
	if got := pseudoHeaderNames(ev.fields); !equalNames(got, want) {
		t.Errorf("upstream pseudo order = %v, want %v", got, want)
	}
}
