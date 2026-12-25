package proxybuild

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1422: the recorder persists a refused over-limit request body (the
// error shape http1.channel builds for RequestBodyTooLarge: header section
// in Raw, the leading max_body_size decoded / wire body bytes in spilled
// BodyBuffers) and releases the buffers the error owns.

const tooLargeHeadWire = "POST /up HTTP/1.1\r\nHost: example.test\r\nContent-Length: 8192\r\n\r\n"

func spilledBuffer(t *testing.T, dir string, b []byte) *bodybuf.BodyBuffer {
	t.Helper()
	bb, err := bodybuf.NewFile(dir, "yorishiro-body-", 0)
	if err != nil {
		t.Fatalf("bodybuf.NewFile: %v", err)
	}
	if _, err := bb.Write(b); err != nil {
		t.Fatalf("bodybuf.Write: %v", err)
	}
	return bb
}

func bodyTooLargeHead(t *testing.T, dir string, body []byte) *http1.RequestHeadError {
	t.Helper()
	return &http1.RequestHeadError{
		Reason:        http1.RequestBodyTooLarge,
		Phase:         http1.RequestHeadPhaseBody,
		Scheme:        "http",
		Raw:           []byte(tooLargeHeadWire),
		Method:        "POST",
		RequestTarget: "/up",
		Proto:         "HTTP/1.1",
		Path:          "/up",
		Authority:     "example.test",
		Headers:       parser.RawHeaders{{Name: "Host", Value: "example.test"}, {Name: "Content-Length", Value: "8192"}},
		Status:        413,
		Response:      []byte("HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
		Started:       time.Now(),
		Err:           errors.New("http1: request body exceeds max_body_size"),
		BodyBuffer:    spilledBuffer(t, dir, body),
		RawBodyBuffer: spilledBuffer(t, dir, body),
		Anomalies: []envelope.Anomaly{
			{Type: envelope.AnomalyBodyTooLarge, Detail: "max_body_size=4096"},
			{Type: envelope.AnomalyRawBodyTruncated, Detail: "RawBody capped at 4096 bytes"},
		},
		ResponseWritten: true,
	}
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("spill dir holds %v after recording; want empty (buffers released)", names)
	}
}

func TestRequestHeadRecorder_BodyTooLarge(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 256) // 4096 bytes
	wire := append([]byte(tooLargeHeadWire), body...)
	cases := []struct {
		name      string
		recordCap int64
		wantBody  []byte
		wantRaw   []byte
		rawCut    bool
	}{
		{name: "record cap above the body", recordCap: 1 << 20, wantBody: body, wantRaw: wire},
		{name: "record cap below the body", recordCap: 1000, wantBody: body[:1000], wantRaw: wire[:1000], rawCut: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store := &headRecStore{}
			rec := buildRequestHeadRecorder(store, nil, "live", tc.recordCap, silentLogger())
			head := bodyTooLargeHead(t, dir, body)
			if !recordH1RequestHead(context.Background(), rec, "conn-1", "example.test:80", head) {
				t.Fatal("recordH1RequestHead = false, want true")
			}

			streams, flows := store.snapshot()
			if len(streams) != 1 || len(flows) != 2 {
				t.Fatalf("streams/flows = %d/%d, want 1/2", len(streams), len(flows))
			}
			st := streams[0]
			if st.State != "error" || st.FailureReason != "request_body_too_large" {
				t.Errorf("stream state/reason = %q/%q, want error/request_body_too_large", st.State, st.FailureReason)
			}
			if st.Tags["phase"] != "body" || st.Tags["wrote_response"] != "true" {
				t.Errorf("Tags phase/wrote_response = %q/%q, want body/true", st.Tags["phase"], st.Tags["wrote_response"])
			}
			send := flows[0]
			if send.Direction != "send" {
				t.Fatalf("flows[0].Direction = %q, want send", send.Direction)
			}
			if !bytes.Equal(send.Body, tc.wantBody) {
				t.Errorf("Body = %d bytes, want %d", len(send.Body), len(tc.wantBody))
			}
			if !send.BodyTruncated {
				t.Error("BodyTruncated = false, want true (the body was cut at max_body_size)")
			}
			if !bytes.Equal(send.RawBytes, tc.wantRaw) {
				t.Errorf("RawBytes = %d bytes, want %d (header section + body wire bytes)", len(send.RawBytes), len(tc.wantRaw))
			}
			if got := send.Metadata["http_anomaly_body_too_large"]; got != "max_body_size=4096" {
				t.Errorf("Metadata[http_anomaly_body_too_large] = %q, want max_body_size=4096", got)
			}
			rawNote := send.Metadata["http_anomaly_raw_body_truncated"]
			if rawNote == "" {
				t.Error("Metadata[http_anomaly_raw_body_truncated] is empty")
			}
			if tc.rawCut != strings.Contains(rawNote, "max_record_body_size") {
				t.Errorf("Metadata[http_anomaly_raw_body_truncated] = %q; record-cap note expected = %v", rawNote, tc.rawCut)
			}
			if send.Method != "POST" || send.URL == nil || send.URL.Path != "/up" {
				t.Errorf("send Method/URL = %q/%v, want POST /up", send.Method, send.URL)
			}
			recv := flows[1]
			if recv.StatusCode != 413 || recv.Metadata["proxy_generated"] != "true" {
				t.Errorf("receive status/proxy_generated = %d/%q, want 413/true", recv.StatusCode, recv.Metadata["proxy_generated"])
			}
			assertDirEmpty(t, dir)
		})
	}
}

func TestRecordH1RequestHead_NilRecorderReleasesBuffers(t *testing.T) {
	dir := t.TempDir()
	head := bodyTooLargeHead(t, dir, []byte("partial body"))
	if !recordH1RequestHead(context.Background(), nil, "conn-1", "", head) {
		t.Fatal("recordH1RequestHead = false, want true")
	}
	assertDirEmpty(t, dir)
}
