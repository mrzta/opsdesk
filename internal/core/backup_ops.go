package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
)

// The backup file of the VPN: made here, and restored on this server or a new one.

// BackupMost is the size of the largest backup that is accepted.
const BackupMost = 32 * 1024 * 1024

var (
	backupIDRe  = regexp.MustCompile(`^(upload|pre-restore)-\d{8}-\d{6}-[0-9a-f]{8}$`)
	fileNameRe  = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	versionOnly = regexp.MustCompile(`[^0-9A-Za-z.+~-]`)
)

// RegisterBackups registers them.
func RegisterBackups(r *Registry) {
	define(r, "backups.create", ModeRead, "Create and return a compressed backup archive of server configuration and state.",
		"helper_failed", "filename:str, data:bytes", backupCreate)
	define(r, "backups.stage", ModeWrite, "Validate and stage an uploaded backup archive for restore preview.",
		"empty_file too_large invalid_backup", "backup_id:str"+rawOut, backupStage)
	define(r, "backups.preview", ModeRead, "Preview the contents and diff of a staged or automatic backup before restoring.",
		"invalid_id helper_failed", "preview:dict[str, Any]", backupPreview)
	define(r, "backups.restore", ModeWrite, "Restore a staged or automatic backup, saving the current state first.",
		"invalid_id not_confirmed helper_failed",
		"pre_restore:str, clients:int, unit:str, peer_count:int | None, notes:tuple[str, ...]"+rawOut, backupRestore)
	define(r, "backups.discard", ModeWrite, "Discard a staged uploaded backup without making any changes.",
		"invalid_id", "backup_id:str, discarded:bool", backupDiscard)
}

func (o OpContext) backupName() string {
	name := strings.Trim(fileNameRe.ReplaceAllString(o.Config.ServerName, "-"), ".-_")
	return shown(name[:min(len(name), 63)], "server")
}

func (o OpContext) backupArgs() []string {
	return []string{"server=" + o.backupName(), "version=" + versionOnly.ReplaceAllString(o.Config.Version, "")}
}

func backupCreate(ctx context.Context, op OpContext, _ none) (any, error) {
	// It holds every key, so a passkey is asked for again.
	if err := op.needConfirmed(false); err != nil {
		return nil, err
	}
	data, err := op.Helper.Call(ctx, append([]string{"backup-create"}, op.backupArgs()...), nil)
	if err != nil {
		op.logAction("backup", "error: "+err.Error())
		return nil, fail("helper_failed", "Backup failed: "+err.Error(), 502)
	}
	name := "opsdesk-vpn-backup-" + op.backupName() + "-" + time.Unix(op.now(), 0).Format("20060102-150405") + ".tar.gz"
	op.logAction("backup", "", field{Key: "file", Value: name}, field{Key: "size", Value: fmt.Sprint(len(data))})
	return map[string]any{"filename": name, "data": data}, nil
}

type backupStageInput struct {
	Data []byte `json:"data" type:"bytes"`
}

func backupStage(ctx context.Context, op OpContext, in backupStageInput) (any, error) {
	if len(in.Data) == 0 {
		return nil, fail("empty_file", "Choose a backup file (.tar.gz) to upload.", 400)
	}
	if len(in.Data) > BackupMost {
		return nil, fail("too_large", "That file is larger than 32 MiB: not a backup from this app.", 413)
	}
	size := field{Key: "size", Value: fmt.Sprint(len(in.Data))}
	res, err := op.helperTold(ctx, in.Data, 0, "backup-stage")
	if err != nil {
		op.logAction("restore_upload", "rejected: "+err.Error(), size)
		return nil, fail("invalid_backup", "Backup not accepted: "+err.Error(), 400)
	}
	op.logAction("restore_upload", "", field{Key: "backup", Value: shown(res["id"], "-")}, size)
	return map[string]any{"backup_id": str(res["id"]), "raw": res}, nil
}

type backupIDInput struct {
	ID string `json:"backup_id"`
}

func knownBackup(id string) error {
	if !backupIDRe.MatchString(id) {
		return fail("invalid_id", "Invalid backup ID.", 404)
	}
	return nil
}

func backupPreview(ctx context.Context, op OpContext, in backupIDInput) (any, error) {
	if err := knownBackup(in.ID); err != nil {
		return nil, err
	}
	res, err := op.order(ctx, order{sorry: "Cannot restore that backup: "}, "backup-preview", "id="+in.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"preview": res}, nil
}

type backupRestoreInput struct {
	ID  string `json:"backup_id"`
	Ack bool   `json:"ack" def:"false"`
}

func backupRestore(ctx context.Context, op OpContext, in backupRestoreInput) (any, error) {
	if err := knownBackup(in.ID); err != nil {
		return nil, err
	}
	if !in.Ack {
		return nil, fail("not_confirmed", "Tick the box to confirm the restore.", 400)
	}
	fresh := !op.VPNReady(ctx)
	id := field{Key: "backup", Value: in.ID}
	res, err := op.order(ctx, order{action: "restore", extra: []field{id}}, append([]string{"backup-restore", "id=" + in.ID}, op.backupArgs()...)...)
	if err != nil {
		return nil, err
	}
	if op.Status != nil {
		op.Status.DropStatus()
	}
	op.forget("")
	op.logAction("restore", "", id, field{Key: "pre_restore", Value: str(has(res, "pre_restore", "-"))},
		field{Key: "clients", Value: shown(res["clients"], "0")})
	notes := texts(res["notes"])
	if fresh { // a restore on a new machine also sets up what a first setup does
		if err := op.helperRun(ctx, 90*time.Second, "server-settle"); err != nil {
			log.Printf("restore on a new machine: %v", err)
			notes = append(notes, err.Error())
		}
		notes = append(notes, op.finishNewServer(ctx)...)
	}
	return map[string]any{
		"pre_restore": str(res["pre_restore"]), "clients": asInt64(res["clients"]), "unit": str(res["unit"]),
		"peer_count": res["peer_count"], "notes": notes, "raw": res,
	}, nil
}

func backupDiscard(ctx context.Context, op OpContext, in backupIDInput) (any, error) {
	if err := knownBackup(in.ID); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(in.ID, "upload-") {
		return map[string]any{"backup_id": in.ID, "discarded": false}, nil
	}
	if _, err := op.helperText(ctx, "backup-discard", "id="+in.ID); err != nil {
		log.Printf("discarding the uploaded backup %s: %v", in.ID, err)
	}
	op.logAction("restore_discard", "", field{Key: "backup", Value: in.ID})
	return map[string]any{"backup_id": in.ID, "discarded": true}, nil
}

// VPNReady is whether this machine has its VPN. Unknown counts as yes: only a clear "no" opens the setup.
func (o OpContext) VPNReady(ctx context.Context) bool {
	if o.Helper == nil {
		return true
	}
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	data, err := o.Helper.Call(ctx, []string{"server-ready"}, nil)
	var got struct{ Configured *bool }
	return err != nil || json.Unmarshal(data, &got) != nil || got.Configured == nil || *got.Configured
}
