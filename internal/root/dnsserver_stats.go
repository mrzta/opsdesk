package root

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// dnsCounts are how many questions were asked, and how many of them blocked: by day, and by day and address. Which
// names were asked is never kept.
type dnsCounts struct {
	Days    map[string][2]int            `json:"days"`
	Clients map[string]map[string][2]int `json:"clients"`
}

func (h *Helper) countsFile() string { return filepath.Join(h.dnsDir(), "stats.json") }

func (h *Helper) loadCounts() *dnsCounts {
	n := &dnsCounts{Days: map[string][2]int{}, Clients: map[string]map[string][2]int{}}
	readJSON(h.countsFile(), n)
	return n
}

func (n *dnsCounts) add(day, client string, which int) {
	sum := n.Days[day]
	sum[which]++
	n.Days[day] = sum
	if n.Clients[day] == nil {
		n.Clients[day] = map[string][2]int{}
	}
	own := n.Clients[day][client]
	own[which]++
	n.Clients[day][client] = own
}

// countQueries adds what dnsmasq logged since the last time, and empties its log.
func (c *Call) countQueries() error {
	if err := os.MkdirAll(c.dnsDir(), 0o755); err != nil { //nolint:gosec // nothing secret in it
		return err
	}
	unlock, err := lock(filepath.Join(c.dnsDir(), ".stats.lock"), true) // two at once would count a line twice
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.OpenFile(c.queryLog(), os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	n := c.loadCounts()
	found, err := n.read(f, c.zones(), time.Now())
	if err == nil {
		err = f.Truncate(0) // at once: dnsmasq writes on, and has nothing written since the end was reached
	}
	if err != nil || !found {
		return err
	}
	days := slices.Sorted(maps.Keys(n.Days))
	for _, day := range days[:max(0, len(days)-31)] {
		delete(n.Days, day)
		delete(n.Clients, day)
	}
	return writeJSON(c.countsFile(), n, 0o644)
}

// read counts the lines of dnsmasq's log until there are no more. It warns of a device that asks for one blocked name
// again and again: its software tries the block over and over, or does not take the answer.
func (n *dnsCounts) read(queries io.Reader, zones []string, now time.Time) (found bool, err error) {
	type question struct {
		client string
		open   bool // not counted as blocked yet
	}
	last := map[string]question{} // by process: the exits' dnsmasqs write here too, in between each other
	again, most := map[string]int{}, map[string]int{}
	for lines := bufio.NewReader(queries); err == nil; {
		var line string
		line, err = lines.ReadString('\n') // Dec 14 13:33:58 dnsmasq[1]: query[A] ads.example from 10.8.0.2
		head, said, _ := strings.Cut(strings.TrimSpace(line), "]: ")
		process := head[strings.LastIndex(head, "[")+1:]
		if strings.HasPrefix(said, "query[") {
			client := said[strings.LastIndex(said, " ")+1:]
			n.add(logDay(line, now), client, 0)
			last[process], found = question{client, true}, true
			continue
		}
		q := last[process]
		name, answer, _ := strings.Cut(strings.TrimPrefix(said, "config "), " is ")
		// An answer from the blocklist. Older versions said NXDOMAIN; the internal names say that too.
		blocked := slices.Contains([]string{"0.0.0.0", "::", "NODATA", "NXDOMAIN"}, answer)
		if !strings.HasPrefix(said, "config ") || !q.open || !blocked || zoneOf(strings.ToLower(name), zones) != "" {
			continue
		}
		last[process] = question{client: q.client} // one block for each question, however many lines answer it
		n.add(logDay(line, now), q.client, 1)
		again[q.client+" "+name]++
		most[q.client] = max(most[q.client], again[q.client+" "+name])
	}
	if err != io.EOF {
		return false, err
	}
	for _, client := range slices.Sorted(maps.Keys(most)) {
		if most[client] >= 30 {
			log.Printf("dns: client %s asked for one blocked name %d times in a minute: it is retrying the block", client, most[client])
		}
	}
	return found, nil
}

// logDay is the day of a line. The log does not name the year: December read in January is last year's.
func logDay(line string, now time.Time) string {
	t, err := time.Parse("Jan _2", line[:min(6, len(line))])
	if err != nil {
		return now.Format(time.DateOnly)
	}
	year := now.Year()
	if t.Month() > now.Month() {
		year--
	}
	return fmt.Sprintf("%d-%s", year, t.Format("01-02"))
}

// cmdDNSStatsCollect runs every minute. It ends a pause of ad blocking too.
func (c *Call) cmdDNSStatsCollect([]string) error {
	if err := c.endPause(); err != nil {
		log.Printf("ad blocking is not back after its pause: %v", err)
	}
	if err := c.countQueries(); err != nil {
		return err
	}
	return c.answer(map[string]bool{"ok": true})
}

// cmdDNSClientStats is today's counts for each device.
func (c *Call) cmdDNSClientStats([]string) error {
	today := time.Now().Format(time.DateOnly)
	clients := map[string]map[string]int{}
	for ip, n := range c.loadCounts().Clients[today] {
		clients[ip] = map[string]int{"queries": n[0], "blocked": n[1]}
	}
	return c.answer(map[string]any{"day": today, "clients": clients})
}
