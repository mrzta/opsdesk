package core

import (
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestInput(t *testing.T) {
	type in struct {
		Name  string         `json:"name"`
		On    bool           `json:"on" def:"true"`
		Days  int            `json:"days" def:"90"`
		Now   *float64       `json:"now" def:"null" type:"float | None"`
		Names []string       `json:"names" def:""`
		More  map[string]any `json:"more" def:"null" type:"dict[str, Any] | None"`
	}
	spec := Spec{Inputs: inputsOf[in]()}
	for body, want := range map[string]string{
		`{"name":"x"}`:                        `{"days":90,"more":null,"name":"x","names":[],"now":null,"on":true}`,
		`{"name":"x","now":1,"more":{"a":1}}`: `{"days":90,"more":{"a":1},"name":"x","names":[],"now":1,"on":true}`,
		`{}`:                                  "name is required",
		`not json`:                            "name is required",
		`null`:                                "name is required",
		`{} {}`:                               "name is required",
		`[1]`:                                 "The body must be a JSON object.",
		`{"z":1,"b":2}`:                       "unknown input: b, z",
		`{"name":null}`:                       "name must be text",
		`{"name":"x","on":"true"}`:            "on must be true or false",
		`{"name":"x","days":1.0}`:             "days must be a whole number",
		`{"name":"x","days":true}`:            "days must be a whole number",
		`{"name":"x","now":"1"}`:              "now has the wrong type",
		`{"name":"x","names":"x"}`:            "names must be a list",
		`{"name":"x","names":["x",1]}`:        "names must be text",
		`{"name":"x","more":[]}`:              "more has the wrong type",
	} {
		var got []byte
		data, err := DecodeBody([]byte(body))
		if err == nil {
			got, err = spec.Input(data, false)
		}
		if err != nil {
			got = []byte(err.Error())
		}
		if string(got) != want {
			t.Errorf("%s\n got %s\nwant %s", body, got, want)
		}
	}
	for query, want := range map[string]string{
		"name=x&on=0&days=+7&now=2.5&names=a": `{"days":7,"more":null,"name":"x","names":["a"],"now":2.5,"on":false}`,
		"name=1&on=TRUE&names=a&names=b":      `{"days":90,"more":null,"name":"1","names":["a","b"],"now":null,"on":true}`,
		"name=x&on=t":                         "on must be true or false",
		"name=x&days=7.5":                     "days must be a whole number",
		"name=x&name=y":                       "name must be text",
	} {
		q, _ := url.ParseQuery(query)
		got, err := spec.Input(QueryData(q), true)
		if err != nil {
			got = []byte(err.Error())
		}
		if string(got) != want {
			t.Errorf("%s\n got %s\nwant %s", query, got, want)
		}
	}
}

func TestNames(t *testing.T) {
	for name, good := range map[string]bool{
		"laptop": true, "a": true, "work.pc_2": true, "1a": true, "": false, "server": false, "123": false, "-bad": false, "a b": false, "waytoolongclientname": false,
	} {
		if validName(name) != good {
			t.Errorf("%q", name)
		}
	}
	for name, want := range map[string]string{
		"alice-ipad": "tablet", "bob-iphone": "phone", "core-router": "router", "pve-node1": "server", "work-macbook": "laptop", "office-pc-1": "desktop",
		"livingroom-tv": "tv", "mystery": "other",
	} {
		if got := guessType(name); got != want {
			t.Errorf("%s is a %s", name, got)
		}
	}
	for agent, want := range map[string]string{
		"Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0": "Edge on Windows",
		"Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Safari/537.36":         "Chrome on Android",
		"Mozilla/5.0 (iPhone) Version/19.0 Safari/604.1":                     "Safari on iOS",
		"curl/8.0": "curl",
		"":         "Unknown browser",
	} {
		if got := describeAgent(agent); got != want {
			t.Errorf("%s: %s", agent, got)
		}
	}
}

func TestWords(t *testing.T) {
	const day = 86400
	for got, want := range map[string]string{
		humanBytes(1023): "1023 B", humanBytes(1536): "1.5 KiB", humanBytes(5 << 50): "5120.0 TiB",
		ago(0, 9): "never", ago(9, 1): "0 s ago", ago(1, 60): "59 s ago", ago(1, 101): "1 min ago", ago(1, 7201): "2 h ago", ago(1, 1+3*day+4*3600): "3 d 4 h ago",
		ago(1, 1+31*day+3600): "31 d ago", durationWords(59): "just now", durationWords(4320): "1 h 12 min", durationWords(2 * day): "2 d",
		rateUnits(0): "0 kbps", rateUnits(1): "8 bps", rateUnits(200): "1.6 kbps", rateUnits(2000): "16 kbps", rateUnits(150_000): "1.2 Mbps",
		rateUnits(20_000_000): "160 Mbps", mbps(1000): "0 Mbps", mbps(1_250_000): "10.0 Mbps", absTime(0): "", cleanText(" a \n b "): "a b",
		cleanText(strings.Repeat("é", 200)): strings.Repeat("é", 120),
	} {
		if got != want {
			t.Errorf("%s instead of %s", got, want)
		}
	}
	for want, entry := range map[string]map[string]any{
		"":                              {},
		"Temporary · 1 minute left":     {"expires_at": 1001.0},
		"Temporary · 59 minutes left":   {"expires_at": 4599.0},
		"Temporary · 1 hour left":       {"expires_at": 4600.0},
		"Temporary · 7 days left":       {"expires_at": 1000.0 + 7*day},
		"Expired on " + absTime(900):    {"expires_at": 900.0},
		"Expired on " + absTime(99_000): {"expires_at": 99_000.0, "expired_at": 950.0},
	} {
		if got := expiryOf(entry, 1000); got["label"] != want {
			t.Errorf("%v instead of %s", got, want)
		}
	}
}

func TestExpiry(t *testing.T) {
	want := time.Date(2031, 5, 6, 7, 8, 0, 0, time.UTC).Unix()
	if got, err := parseExpiry("at", "2031-05-06T09:08+02:00"); err != nil || got != want {
		t.Error(got, err)
	}
	if got, err := parseExpiry("1d", ""); err != nil || got < time.Now().Unix()+86399 {
		t.Error(got, err)
	}
}

func TestRates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRateTracker()
		for _, x := range []struct{ wait, rx, tx, up, down int }{
			{0, 1000, 2000, 0, 0},
			{2, 2000, 4000, 0, 0}, // too soon to tell
			{8, 11000, 7000, 1000, 500},
			{5, 100, 100, 0, 0}, // the counters began again
			{5, 600, 100, 100, 0},
			{121, 700, 100, 0, 0}, // too long ago to be of now
		} {
			time.Sleep(time.Duration(x.wait) * time.Second)
			got := r.Update([]PeerSample{{"k", int64(x.rx), int64(x.tx)}})["k"]
			if got.RXBps != float64(x.up) || got.TXBps != float64(x.down) {
				t.Errorf("%+v: %+v", x, got)
			}
		}
	})
}
