package hostpattern

import "testing"

func TestMatchAndOverlap(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"*.bankturov.ru", "novosibirsk.bankturov.ru", true},
		{"*.bankturov.ru", "x.y.bankturov.ru", true},
		{"*.bankturov.ru", "bankturov.ru", false},
		{"*.bankturov.ru", "evilbankturov.ru", false},
		{"*.bankturov.ru", "bankturov.ru.evil.test", false},
		{"bankturov.ru", "bankturov.ru", true},
	} {
		if got := Match(tc.pattern, tc.host); got != tc.want {
			t.Errorf("Match(%q,%q)=%v", tc.pattern, tc.host, got)
		}
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"*.bankturov.ru", "city.bankturov.ru", true},
		{"*.bankturov.ru", "*.city.bankturov.ru", true},
		{"*.bankturov.ru", "bankturov.ru", false},
		{"*.bankturov.ru", "*.other.ru", false},
	} {
		if got := Overlap(tc.a, tc.b); got != tc.want {
			t.Errorf("Overlap(%q,%q)=%v", tc.a, tc.b, got)
		}
	}
	for _, invalid := range []string{"*", "*.ru", "*.*.example.test", "EXAMPLE.test", "*.192.0.2.1", "https://example.test"} {
		if Valid(invalid) {
			t.Errorf("accepted %q", invalid)
		}
	}
}
