package server

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// What a VPN device may see and change about itself, without anybody signing in: its own exit node. WireGuard ties
// a device's address to its key, so a request from that address is that device. It hears about no other device.

// A web page open on the device can't send this header: the browser asks first, and nothing here allows it.
const deviceHeader = "X-OpsDesk-Device"

// inside is the device that a request comes from through the VPN, or "".
//
// Only the connection itself counts. What a proxy says about who asks can be what a stranger wrote, when the proxy passes it on.
func (s *Server) inside(r *http.Request) string {
	peer := proxy.StripPort(r.RemoteAddr)
	if proxied(r) || proxy.IsTrusted(peer, s.Config.TrustedProxies) {
		return ""
	}
	return core.DeviceAt(r.Context(), s.OpContext, peer)
}

func proxied(r *http.Request) bool {
	// Also an empty one counts: a proxy may have added its own line after it.
	return slices.ContainsFunc([]string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "Via"}, func(h string) bool { return len(r.Header[h]) > 0 })
}

// device is the context of the device that asks, or false once the refusal is written.
func (s *Server) device(w http.ResponseWriter, r *http.Request) (core.OpContext, bool) {
	op := s.opCtx(r)
	op.SessionID, op.CallerUser = "", ""
	// Behind a proxy nobody named in OPSDESK_TRUSTED_PROXY everyone has the proxy's address, maybe a device's.
	unknownProxy := proxied(r) && !proxy.IsTrusted(proxy.StripPort(r.RemoteAddr), s.Config.TrustedProxies)
	if r.Header.Get(deviceHeader) == "1" && !unknownProxy {
		if name := core.DeviceAt(r.Context(), op, op.CallerIP); name != "" {
			op.CallerUser, op.AppToken = "device:"+name, core.DeviceToken(name)
			return op, true
		}
	}
	writeV1Error(w, http.StatusForbidden, "forbidden", "Only a device on this server's VPN can use this.")
	return op, false
}

// handleDevice has the shape of app.status, without the other devices.
func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	op, ok := s.device(w, r)
	if !ok {
		return
	}
	full, out := core.AppStatus(r.Context(), op, r.URL.Query().Get("newest_app") == "true"), map[string]any{}
	for _, k := range []string{"version", "server_name", "missing", "me", "tray", "tray_error"} {
		if v, has := full[k]; has {
			out[k] = v
		}
	}
	health, _ := full["health"].(map[string]any)
	out["health"] = map[string]any{"state": health["state"], "label": health["label"], "detail": ""}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": out})
}

// handleDeviceLAN is a PC that offers the network it is on, or stops it.
func (s *Server) handleDeviceLAN(w http.ResponseWriter, r *http.Request) {
	op, ok := s.device(w, r)
	if !ok {
		return
	}
	var body struct {
		Net string `json:"net"`
		Key string `json:"public_key"`
		// A PC that offers to be an exit node. An app from before this says nothing, and offers none.
		Exit bool `json:"exit"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultFormLimit)).Decode(&body) != nil {
		writeV1Error(w, http.StatusBadRequest, "invalid_input", "Say which network.")
		return
	}
	out, err := core.OfferLAN(r.Context(), op, body.Net, body.Key, body.Exit)
	if err != nil {
		refuseStranger(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": out})
}

func (s *Server) handleDeviceExit(w http.ResponseWriter, r *http.Request) {
	op, ok := s.device(w, r)
	if !ok {
		return
	}
	var body map[string]any
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultFormLimit)).Decode(&body)
	node, ok := body["exit"].(string)
	if !ok || len([]rune(node)) > 100 {
		writeV1Error(w, http.StatusBadRequest, "invalid_input", "Choose an exit node.")
		return
	}
	if key, ok := body["public_key"].(string); ok {
		oneTunnel, _ := body["one_tunnel"].(bool)
		direct, err := core.DirectExit(r.Context(), op, node, key, oneTunnel)
		if err != nil {
			refuseStranger(w, r, err)
			return
		}
		if direct != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{
				"exit": node, "new_config": false, "address": "", "direct": direct,
			}})
			return
		}
	}
	if node != "" && core.OnlyVPN(r.Context(), op, op.AppToken.Device) {
		// The server can't change what the device sends into the VPN, so the exit would do nothing.
		writeV1Error(w, http.StatusConflict, "own_network_only",
			"This device only uses the VPN for your own network. An exit node needs all traffic to use it.")
		return
	}
	done, err := core.AppSetExit(r.Context(), op, node)
	if err != nil {
		refuseStranger(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{
		"exit": done["exit"], "new_config": false, "address": done["address"],
	}})
}

// handleDeviceDirect is a device that wants to reach its other devices without this server in between, or no longer.
func (s *Server) handleDeviceDirect(w http.ResponseWriter, r *http.Request) {
	op, ok := s.device(w, r)
	if !ok {
		return
	}
	var body struct {
		On    bool   `json:"on"`
		Local string `json:"local"` // where the device is on its own network
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultFormLimit)).Decode(&body) != nil {
		writeV1Error(w, http.StatusBadRequest, "invalid_input", "Say on or off.")
		return
	}
	out, err := core.WantDirect(r.Context(), op, body.On, body.Local)
	if err != nil {
		refuseStranger(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": out})
}
