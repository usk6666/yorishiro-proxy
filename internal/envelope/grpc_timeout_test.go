package envelope

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// grpcTimeoutUnitDurations maps a grpc-timeout unit byte to its duration,
// per the gRPC over HTTP/2 spec (TimeoutUnit).
var grpcTimeoutUnitDurations = map[byte]time.Duration{
	'H': time.Hour,
	'M': time.Minute,
	'S': time.Second,
	'm': time.Millisecond,
	'u': time.Microsecond,
	'n': time.Nanosecond,
}

// checkGRPCTimeoutSpec asserts that s is a spec-valid grpc-timeout value
// (1-8 ASCII digits followed by one unit) whose whole-unit part is not
// below d. Outside the millisecond unit the value must also cover d
// itself, so a coarsening that truncates instead of rounding up fails.
// (The millisecond form of FormatGRPCTimeoutMillis truncates a sub-ms
// remainder by design, so for 'm' only whole units are compared.)
func checkGRPCTimeoutSpec(t *testing.T, name string, d time.Duration, s string) {
	t.Helper()
	if len(s) < 2 {
		t.Fatalf("%s(%d ns) = %q, want <digits><unit>", name, int64(d), s)
	}
	digits, unit := s[:len(s)-1], s[len(s)-1]
	if len(digits) > 8 {
		t.Errorf("%s(%d ns) = %q: %d digits, the spec allows at most 8", name, int64(d), s, len(digits))
	}
	ud, ok := grpcTimeoutUnitDurations[unit]
	if !ok {
		t.Fatalf("%s(%d ns) = %q: unknown unit %q", name, int64(d), s, unit)
	}
	v, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		t.Fatalf("%s(%d ns) = %q: %v", name, int64(d), s, err)
	}
	if v < int64(d/ud) {
		t.Errorf("%s(%d ns) = %q shortens the deadline", name, int64(d), s)
	}
	if unit != 'm' && v <= int64(math.MaxInt64/ud) && time.Duration(v)*ud < d {
		t.Errorf("%s(%d ns) = %q is below the duration (not rounded up)", name, int64(d), s)
	}
}

// sweepGRPCTimeoutDurations is a spread of durations around the 8-digit
// boundary of every unit, plus the extremes of time.Duration.
func sweepGRPCTimeoutDurations() []time.Duration {
	var out []time.Duration
	units := []time.Duration{time.Nanosecond, time.Microsecond, time.Millisecond, time.Second, time.Minute, time.Hour}
	for _, u := range units {
		for _, v := range []int64{1, 7, 99999999, 100000000, 100000001, 123456789} {
			if v > int64(math.MaxInt64/u)-1 {
				continue
			}
			d := time.Duration(v) * u
			out = append(out, d, d+1, d-1, d+time.Duration(v%997))
		}
	}
	return append(out, math.MaxInt64, math.MaxInt64-1, math.MaxInt64/2)
}

func TestFormatGRPCTimeoutLargestUnit_Values(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   time.Duration
		want string
	}{
		// Largest exact unit, unchanged.
		{"hour", time.Hour, "1H"},
		{"minutes", 90 * time.Minute, "90M"},
		{"seconds", 30 * time.Second, "30S"},
		{"millis", 1500 * time.Millisecond, "1500m"},
		{"micros", 250 * time.Microsecond, "250u"},
		{"nanos", 5 * time.Nanosecond, "5n"},
		{"8_digit_millis", 99999999 * time.Millisecond, "99999999m"},
		{"100000000ms_is_exact_seconds", 100000000 * time.Millisecond, "100000S"},
		{"zero", 0, ""},
		{"negative", -time.Second, ""},
		// Coarsened (rounded up) to stay within 8 digits.
		{"plugin_123456789ns", 123456789 * time.Nanosecond, "123457u"},
		{"1s_plus_1ns", time.Second + time.Nanosecond, "1000001u"},
		{"100000001ms", 100000001 * time.Millisecond, "100001S"},
		{"max_duration", math.MaxInt64, "2562048H"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := FormatGRPCTimeoutLargestUnit(tt.in); got != tt.want {
				t.Errorf("FormatGRPCTimeoutLargestUnit(%d ns) = %q, want %q", int64(tt.in), got, tt.want)
			}
		})
	}
}

func TestFormatGRPCTimeoutLargestUnit_SpecBound(t *testing.T) {
	t.Parallel()
	for _, d := range sweepGRPCTimeoutDurations() {
		if d <= 0 {
			continue
		}
		checkGRPCTimeoutSpec(t, "FormatGRPCTimeoutLargestUnit", d, FormatGRPCTimeoutLargestUnit(d))
	}
}

func TestFormatGRPCTimeoutMillis_Values(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   time.Duration
		want string
	}{
		{"one_second", time.Second, "1000m"},
		{"sub_ms_floor", 500 * time.Microsecond, "1m"},
		{"ms_truncated", 1500 * time.Microsecond, "1m"},
		{"8_digit_millis", 99999999 * time.Millisecond, "99999999m"},
		{"zero", 0, ""},
		{"negative", -time.Second, ""},
		// Beyond 8 digits of milliseconds: coarsened (rounded up).
		{"100000000ms", 100000000 * time.Millisecond, "100000S"},
		{"100000s_plus_1ns", 100000*time.Second + time.Nanosecond, "100001S"},
		{"max_duration", math.MaxInt64, "2562048H"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := FormatGRPCTimeoutMillis(tt.in); got != tt.want {
				t.Errorf("FormatGRPCTimeoutMillis(%d ns) = %q, want %q", int64(tt.in), got, tt.want)
			}
		})
	}
}

func TestFormatGRPCTimeoutMillis_SpecBound(t *testing.T) {
	t.Parallel()
	for _, d := range sweepGRPCTimeoutDurations() {
		if d <= 0 {
			continue
		}
		checkGRPCTimeoutSpec(t, "FormatGRPCTimeoutMillis", d, FormatGRPCTimeoutMillis(d))
	}
}
