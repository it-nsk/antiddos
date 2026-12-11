package config

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

var durationTokens = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?|\.\d+)(ns|us|µs|ms|s|m|h|d)`)

// ParseDuration accepts Go durations plus d (24 hours) and case-insensitive
// unit suffixes for block settings edited in the web interface.
func ParseDuration(value string) (time.Duration, error) {
	tokens := durationTokens.FindAllStringSubmatch(value, -1)
	var found strings.Builder
	var normalized strings.Builder
	for _, token := range tokens {
		found.WriteString(token[0])
		unit := strings.ToLower(token[2])
		if unit != "d" {
			normalized.WriteString(token[1])
			normalized.WriteString(unit)
			continue
		}
		days, ok := new(big.Rat).SetString(token[1])
		if !ok {
			return 0, fmt.Errorf("invalid duration %q", value)
		}
		nanos := new(big.Rat).Mul(days, new(big.Rat).SetInt64(24*int64(time.Hour)))
		wholeNanos, remainder := new(big.Int).QuoRem(nanos.Num(), nanos.Denom(), new(big.Int))
		if remainder.Sign() > 0 {
			wholeNanos.Add(wholeNanos, big.NewInt(1))
		}
		if !wholeNanos.IsInt64() {
			return 0, fmt.Errorf("duration %q overflows", value)
		}
		normalized.WriteString(wholeNanos.String())
		normalized.WriteString("ns")
	}
	if found.Len() == 0 || !strings.EqualFold(found.String(), value) {
		return time.ParseDuration(value)
	}
	return time.ParseDuration(normalized.String())
}
