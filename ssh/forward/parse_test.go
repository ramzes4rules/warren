package forward_test

import (
	"testing"

	"github.com/ramzes4rules/warren/ssh/forward"
)

func TestParse(t *testing.T) {
	tcp, unix := forward.TCP, forward.Unix
	var none forward.Endpoint
	for _, tc := range []struct {
		spec           string
		listen, target forward.Endpoint
	}{
		{"8080:db:5432", tcp("localhost:8080"), tcp("db:5432")},
		{"8080 db:5432", tcp("localhost:8080"), tcp("db:5432")}, // ssh_config form
		{"127.0.0.1:8080:db:5432", tcp("127.0.0.1:8080"), tcp("db:5432")},
		{"*:8080:db:5432", tcp(":8080"), tcp("db:5432")},
		{":8080:db:5432", tcp(":8080"), tcp("db:5432")},
		{"[::1]:8080:[2001:db8::1]:80", tcp("[::1]:8080"), tcp("[2001:db8::1]:80")},
		{"8080:/run/pg.sock", tcp("localhost:8080"), unix("/run/pg.sock")},
		{"0.0.0.0:8080:/run/pg.sock", tcp("0.0.0.0:8080"), unix("/run/pg.sock")},
		{"/tmp/l.sock:db:5432", unix("/tmp/l.sock"), tcp("db:5432")},
		{"/tmp/l.sock:/run/pg.sock", unix("/tmp/l.sock"), unix("/run/pg.sock")},
	} {
		l, tg, err := forward.ParseLocal(tc.spec)
		if err != nil || l != tc.listen || tg != tc.target {
			t.Errorf("ParseLocal(%q) = %v, %v, %v; want %v, %v", tc.spec, l, tg, err, tc.listen, tc.target)
		}
		l, tg, err = forward.ParseRemote(tc.spec)
		if err != nil || l != tc.listen || tg != tc.target {
			t.Errorf("ParseRemote(%q) = %v, %v, %v", tc.spec, l, tg, err)
		}
	}
	for _, tc := range []struct {
		spec   string
		listen forward.Endpoint
	}{
		{"1080", tcp("localhost:1080")},
		{"127.0.0.1:1080", tcp("127.0.0.1:1080")},
		{"*:1080", tcp(":1080")},
		{"[::1]:1080", tcp("[::1]:1080")},
	} {
		l, err := forward.ParseDynamic(tc.spec)
		if err != nil || l != tc.listen {
			t.Errorf("ParseDynamic(%q) = %v, %v", tc.spec, l, err)
		}
		l, tg, err := forward.ParseRemote(tc.spec)
		if err != nil || l != tc.listen || tg != none {
			t.Errorf("ParseRemote(%q) = %v, %v, %v; want remote dynamic", tc.spec, l, tg, err)
		}
		if _, _, err := forward.ParseLocal(tc.spec); err == nil {
			t.Errorf("ParseLocal(%q): want an error", tc.spec)
		}
	}
	for _, bad := range []string{
		"", "x", "8080:db", "8080:db:http", "99999:db:1", "a:b:c:d:e", "[::1:8080:db:1",
		"8080::5432", "/a:/b:/c", "h:8080:/a:/b",
	} {
		if l, tg, err := forward.ParseLocal(bad); err == nil {
			t.Errorf("ParseLocal(%q) = %v, %v; want an error", bad, l, tg)
		}
	}
	if _, err := forward.ParseDynamic("8080:db:5432"); err == nil {
		t.Error("ParseDynamic with a target: want an error")
	}
	if (forward.Endpoint{}).IsZero() != true || tcp("a:1").String() != "a:1" {
		t.Error("Endpoint helpers")
	}
}
