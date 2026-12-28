package container

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// restore puts a backup from the Move link into a new server, before its VPN is made.
func (c *container) restore(link string) {
	fmt.Println("Restoring a backup into this new server ...")
	backup, err := fetch(link, strings.ToLower(strings.TrimSpace(os.Getenv("OPSDESK_VPN_RESTORE_SHA256"))))
	if err != nil {
		warn("could not download the backup from the Move link: %v", err)
		return
	}
	var staged struct{ ID string }
	out, err := c.do(bytes.NewReader(backup), "backup-stage")
	if err == nil {
		err = json.Unmarshal(out, &staged)
	}
	if err != nil {
		warn("the download is not a valid backup: %v", err)
		return
	}
	if _, err := c.do(nil, "backup-restore", "id="+staged.ID, "server="+hostName(), "version="+c.cfg.Version); err != nil {
		warn("the backup could not be restored; this server is empty: %v", err)
		return
	}
	fmt.Println("Backup restored.")
}

const backupMost = 64 << 20

// fetch downloads a backup. It must match the checksum when there is one. An http link needs one, because anybody on
// the way could swap the backup, and no link leads from https to http.
func fetch(link, checksum string) ([]byte, error) {
	web := func(u *url.URL) bool { return u.Scheme == "https" || u.Scheme == "http" }
	u, err := url.Parse(link)
	if err != nil || !web(u) {
		return nil, errors.New("the restore link must start with https:// or http://")
	}
	if checksum == "" && u.Scheme != "https" {
		return nil, errors.New("an http:// restore link also needs OPSDESK_VPN_RESTORE_SHA256")
	}
	client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !web(r.URL) || via[len(via)-1].URL.Scheme == "https" && r.URL.Scheme != "https" || len(via) >= 10 {
			return fmt.Errorf("refusing to follow a redirect to %s", r.URL.Scheme)
		}
		return nil
	}}
	resp, err := client.Get(link)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, backupMost+1))
	if err != nil {
		return nil, err
	}
	if len(data) > backupMost {
		return nil, fmt.Errorf("the backup is larger than %d MiB", backupMost>>20)
	}
	if sum := sha256.Sum256(data); checksum != "" && hex.EncodeToString(sum[:]) != checksum {
		return nil, errors.New("the download does not match OPSDESK_VPN_RESTORE_SHA256")
	}
	return data, nil
}
