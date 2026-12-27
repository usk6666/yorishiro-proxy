package proxybuild

import (
	"context"
	"fmt"
	"io"
	"strconv"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// resolveRecordCap returns max_record_body_size, or config.MaxBodySize
// when unset (as RecordStep does).
func resolveRecordCap(recordCap int64) int64 {
	if recordCap > 0 {
		return recordCap
	}
	return config.MaxBodySize
}

// projectRequestHeadAnomalies records head's anomalies under the Metadata
// keys RecordStep uses, so query decodes them the same way.
func projectRequestHeadAnomalies(fl *flow.Flow, head *http1.RequestHeadError) {
	for _, a := range head.Anomalies {
		fl.Metadata[pipeline.HTTPAnomalyMetadataKey(a.Type)] = a.Detail
	}
}

// projectRefusedRequestBody adds the body of a request refused for
// exceeding max_body_size (USK-1422) to its send flow: Body is the leading
// decoded bytes and RawBytes the header section followed by the leading
// body wire bytes, both cut at recordCap as RecordStep cuts them. Body is
// always marked truncated — the proxy stopped reading at max_body_size.
// At most recordCap+1 bytes are read from each spilled buffer.
func projectRefusedRequestBody(ctx context.Context, fl *flow.Flow, head *http1.RequestHeadError, recordCap int64) error {
	body, _, err := readCappedBody(ctx, head.Body, head.BodyBuffer, recordCap)
	if err != nil {
		return fmt.Errorf("read refused request body: %w", err)
	}
	fl.Body = body
	fl.BodyTruncated = true

	hasRawBody := len(head.RawBody) > 0 || (head.RawBodyBuffer != nil && head.RawBodyBuffer.Len() > 0)
	raw, rawCut := head.Raw, false
	if remain := recordCap - int64(len(head.Raw)); remain <= 0 {
		rawCut = remain < 0 || hasRawBody
		raw = head.Raw[:recordCap:recordCap]
	} else if hasRawBody {
		rawBody, cut, err := readCappedBody(ctx, head.RawBody, head.RawBodyBuffer, remain)
		if err != nil {
			return fmt.Errorf("read refused request raw body: %w", err)
		}
		raw = append(append(make([]byte, 0, len(head.Raw)+len(rawBody)), head.Raw...), rawBody...)
		rawCut = cut
	}
	fl.RawBytes = raw
	fl.Metadata["raw_captured_bytes"] = strconv.Itoa(len(raw))
	if rawCut {
		key := pipeline.HTTPAnomalyMetadataKey(envelope.AnomalyRawBodyTruncated)
		note := "recorded raw bytes capped at " + strconv.FormatInt(recordCap, 10) + " bytes (max_record_body_size)"
		if prev := fl.Metadata[key]; prev != "" {
			note = prev + "; " + note
		}
		fl.Metadata[key] = note
	}
	return nil
}

// readCappedBody returns the leading limit bytes held in mem or bb (at most
// one is set) and whether there were more. bb is read through a fresh
// Reader, never Released here.
func readCappedBody(ctx context.Context, mem []byte, bb *bodybuf.BodyBuffer, limit int64) ([]byte, bool, error) {
	if bb == nil {
		if int64(len(mem)) > limit {
			return mem[:limit:limit], true, nil
		}
		return mem, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	r, err := bb.Reader()
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > limit {
		return b[:limit:limit], true, nil
	}
	return b, false, nil
}
