package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrzta/opsdesk/internal/secretbox"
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
	define(r, "backups.create", ModeRead, "Create and return a compressed backup archive of server configuration and state, encrypted when a password is given.",
		"helper_failed short_password", "filename:str, data:bytes", backupCreate)
	define(r, "backups.stage", ModeWrite, "Validate and stage an uploaded backup archive for restore preview.",
		"empty_file too_large invalid_backup password_needed wrong_password", "backup_id:str"+rawOut, backupStage)
	define(r, "backups.preview", ModeRead, "Preview the contents and diff of a staged or automatic backup before restoring.",
		"invalid_id helper_failed", "preview:dict[str, Any]", backupPreview)
	define(r, "backups.restore", ModeWrite, "Restore a staged or automatic backup, saving the current state first.",
		"invalid_id not_confirmed confirm_needed helper_failed",
		"pre_restore:str, clients:int, unit:str, peer_count:int | None, notes:tuple[str, ...]"+rawOut, backupRestore)
}

func (o OpContext) backupName() string {
	name := strings.Trim(fileNameRe.ReplaceAllString(o.Config.ServerName, "-"), ".-_")
	return shown(name[:min(len(name), 63)], "server")
}

func (o OpContext) backupArgs() []string {
	return []string{"server=" + o.backupName(), "version=" + versionOnly.ReplaceAllString(o.Config.Version, "")}
}

// backupPassword is the least length of one: whoever finds the file can try as many as they like.
const backupPassword = 10

type backupCreateInput struct {
	Password string `json:"password" def:""`
}

func backupCreate(ctx context.Context, op OpContext, in backupCreateInput) (any, error) {
	if in.Password != "" && utf8.RuneCountInString(in.Password) < backupPassword {
		return nil, fail("short_password", fmt.Sprintf("Use at least %d characters: whoever finds the file can try as many passwords as they like.", backupPassword), 400)
	}
	if err := op.needConfirmed(); err != nil {
		return nil, err
	}
	data, err := op.Helper.Call(ctx, append([]string{"backup-create"}, op.backupArgs()...), nil)
	if err != nil {
		op.Log("backup", "error: "+err.Error())
		return nil, fail("helper_failed", "Backup failed: "+err.Error(), 502)
	}
	name := "opsdesk-vpn-backup-" + op.backupName() + "-" + time.Unix(op.now(), 0).Format("20060102-150405") + ".tar.gz"
	if in.Password != "" {
		data, name = secretbox.LockFile(data, in.Password), name+".locked"
	}
	op.Log("backup", "", field{Key: "file", Value: name}, field{Key: "size", Value: fmt.Sprint(len(data))})
	return map[string]any{"filename": name, "data": data}, nil
}

type backupStageInput struct {
	Data     []byte `json:"data" type:"bytes"`
	Password string `json:"password" def:""`
}

func backupStage(ctx context.Context, op OpContext, in backupStageInput) (any, error) {
	if len(in.Data) == 0 {
		return nil, fail("empty_file", "Choose a backup file to upload.", 400)
	}
	most := BackupMost
	if secretbox.IsLocked(in.Data) {
		most += secretbox.FileMore
	}
	if len(in.Data) > most {
		return nil, fail("too_large", "That file is larger than 32 MiB: not a backup from this app.", 413)
	}
	size := field{Key: "size", Value: fmt.Sprint(len(in.Data))}
	if secretbox.IsLocked(in.Data) {
		if in.Password == "" {
			return nil, fail("password_needed", "This backup is locked. Type the password that it was made with.", 400)
		}
		plain, err := secretbox.OpenFile(in.Data, in.Password)
		if err != nil {
			op.Log("restore_upload", "rejected: "+err.Error(), size)
			return nil, fail("wrong_password", "That does not open the backup: the password is wrong, or the file is damaged.", 400)
		}
		in.Data = plain
	}
	res, err := op.helperTold(ctx, in.Data, "backup-stage")
	if err != nil {
		op.Log("restore_upload", "rejected: "+err.Error(), size)
		return nil, fail("invalid_backup", "Backup not accepted: "+err.Error(), 400)
	}
	op.Log("restore_upload", "", field{Key: "backup", Value: shown(res["id"], "-")}, size)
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
	if op.VPNReady(ctx) { // on a new server there is nothing to take over yet
		if err := op.needConfirmed(); err != nil {
			return nil, err
		}
	}
	id := field{Key: "backup", Value: in.ID}
	res, err := op.order(ctx, order{action: "restore", extra: []field{id}}, append([]string{"backup-restore", "id=" + in.ID}, op.backupArgs()...)...)
	if err != nil {
		return nil, err
	}
	op.Status.forget(true)
	op.Helper.Invalidate("")
	op.Log("restore", "", id, field{Key: "pre_restore", Value: str(has(res, "pre_restore", "-"))},
		field{Key: "clients", Value: shown(res["clients"], "0")})
	notes := texts(res["notes"])
	// The network, the DNS and the page move to the addresses of the backup, as after a first setup.
	if err := op.helperRun(ctx, 90*time.Second, "server-settle"); err != nil {
		log.Printf("restore: %v", err)
		notes = append(notes, err.Error())
	}
	notes = append(notes, op.finishNewServer(ctx)...)
	if st, err := op.helperJSON(ctx, "links-status"); err == nil && slices.ContainsFunc(rows(st["nodes"]), func(n map[string]any) bool { return n["provider"] == "pia" }) {
		notes = append(notes, "Private Internet Access: add your account again under Exit nodes, with the same place. Until then the devices that use it have no internet.")
	}
	return map[string]any{
		"pre_restore": str(res["pre_restore"]), "clients": asInt64(res["clients"]), "unit": str(res["unit"]),
		"peer_count": res["peer_count"], "notes": notes, "raw": res,
	}, nil
}

// VPNReady is whether this machine has its VPN. Unknown counts as yes: only a clear "no" opens the setup.
func (o OpContext) VPNReady(ctx context.Context) bool {
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	data, err := o.Helper.Call(ctx, []string{"server-ready"}, nil)
	var got struct{ Configured *bool }
	return err != nil || json.Unmarshal(data, &got) != nil || got.Configured == nil || *got.Configured
}
