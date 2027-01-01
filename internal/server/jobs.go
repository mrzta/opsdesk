package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	firstRun = 20 * time.Second
	runEvery = time.Minute
	runMost  = 10 * time.Minute
)

// Collect does the work of one minute now.
func (s *Server) Collect(ctx context.Context) map[string]any {
	ctx, stop := context.WithTimeout(ctx, runMost)
	defer stop()
	return core.Collect(ctx, s.OpContext)
}

// RunJobs does the work of every minute until ctx ends, and finishes that of the last one.
func (s *Server) RunJobs(ctx context.Context) {
	for _, old := range []string{"spool", "logs.db", "logs.db-wal", "logs.db-shm"} { // of versions up to 4.3
		_ = os.RemoveAll(s.Config.Path(old))
	}
	safely(func() { core.FollowNames(ctx, s.OpContext) }) // what each device may reach: at once, not only with the first minute
	next := time.NewTimer(firstRun)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		safely(func() { s.Collect(context.WithoutCancel(ctx)) })
		next.Reset(runEvery)
	}
}

// safely: one bad minute must not end all the next ones, nor the VPN with them.
func safely(do func()) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("ERROR jobs: %v\n%s", p, debug.Stack())
		}
	}()
	do()
}

// The backup file: a download, and an upload that is only checked. Restoring it is `backups.restore`.

// handleBackup is for programs of the admin that keep the file somewhere safe. The web page always asks for a password (handleLockedBackup).
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) { s.sendBackup(w, r, nil) }

func (s *Server) handleLockedBackup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Password == "" {
		writeV1Error(w, http.StatusBadRequest, "short_password", "Choose a password for the backup.")
		return
	}
	s.sendBackup(w, r, map[string]any{"password": in.Password})
}

func (s *Server) sendBackup(w http.ResponseWriter, r *http.Request, in map[string]any) {
	made, err := s.run(r, "backups.create", in)
	if err != nil {
		refuse(w, err)
		return
	}
	data, _ := made["data"].([]byte)
	kind := "application/gzip"
	if in != nil {
		kind = "application/octet-stream"
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", attachment(jsonstate.Text(made["filename"])))
	_, _ = w.Write(data)
}

func (s *Server) handleBackupUpload(w http.ResponseWriter, r *http.Request) {
	var big *http.MaxBytesError
	var file multipart.File
	var head *multipart.FileHeader
	err := r.ParseMultipartForm(backupBodyLimit) // in memory: the container's /tmp is small
	if err == nil {
		file, head, err = r.FormFile("archive")
	}
	if r.ContentLength > backupBodyLimit || errors.As(err, &big) || err != nil && strings.Contains(err.Error(), "too large") {
		writeV1Error(w, http.StatusRequestEntityTooLarge, "too_large", "That is larger than 32 MiB.")
		return
	}
	if err != nil || head.Filename == "" {
		writeV1Error(w, http.StatusBadRequest, "empty_file", "Choose a backup file.")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file) // the whole request is limited already
	if err != nil {
		refuse(w, err)
		return
	}
	found, err := s.run(r, "backups.stage", map[string]any{"data": data, "password": r.PostFormValue("password")})
	if err != nil {
		refuse(w, err)
		return
	}
	writeResult(w, map[string]any{"backup_id": found["backup_id"]})
}
