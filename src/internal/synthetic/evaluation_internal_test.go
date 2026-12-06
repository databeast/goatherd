package synthetic

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestAddressRangeUnion(t *testing.T) {
	tests := []struct {
		prefixes []string
		want     []addressRange
	}{
		{[]string{"0.0.0.0/0", "10.0.0.0/8"}, []addressRange{{0, 1 << 32}}},
		{[]string{"10.0.0.0/24", "10.0.0.128/25", "10.0.1.0/24"}, []addressRange{{167772160, 167772672}}},
		{[]string{"0.0.0.0/32", "255.255.255.255/32"}, []addressRange{{0, 1}, {4294967295, 4294967296}}},
	}
	for _, tt := range tests {
		var ranges []addressRange
		for _, prefix := range tt.prefixes {
			ranges = append(ranges, prefixRange(netip.MustParsePrefix(prefix)))
		}
		if got := mergeRanges(ranges); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%v: got %+v, want %+v", tt.prefixes, got, tt.want)
		}
	}
}
