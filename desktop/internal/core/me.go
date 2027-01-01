package core

import "wintray/internal/vpn/wire"

// Me is what the server says about this app token: "look", "exit" or "manage".
// "manage" also brings this PC's VPN settings.
type Me struct {
	Device     string   `json:"device"`
	Address    string   `json:"address"` // of this device in the VPN; "": a server from before 4.22
	Person     string   `json:"person"`  // whose device this is
	Scope      string   `json:"scope"`
	Exit       string   `json:"exit"`
	Choices    []string `json:"choices"`
	Direct     []string `json:"direct"`      // the choices this PC can connect to by itself
	DirectExit string   `json:"direct_exit"` // the one it does that with: the server carries nothing else of this PC
	CanSetExit bool     `json:"can_set_exit"`
	Networks   []string `json:"networks"` // with a direct exit: what the server still carries
	Names      []Name   `json:"names"`    // of the other devices that this one reaches; nil: a server from before 4.8.0
	Ending     string   `json:"ending"`   // of the names, as the owner chose it; "": there are none, only addresses
	// The other devices that this one may reach without the server in between, when it asked for that (PeerToPeer).
	Peers      []wire.Peer `json:"peers"`
	PeerToPeer bool        `json:"peer_to_peer"`
	// Whether this device ever said that it wants that, or not: an app that can do it says yes by itself when it never did. nil: a
	// server from before 4.26.0.
	PeerToPeerSaid *bool  `json:"peer_to_peer_said"`
	PeerLocal      string `json:"peer_local"` // where this PC is on its own network, as it said last
	// Ways are the server's own addresses with the port of its tunnel, for when its name is not found.
	Ways []string `json:"ways"`
	Host string   `json:"host"` // what the other devices call this one, like lenovo.home.example; "": no ending, or a server before 4.20
	LAN  *LAN     `json:"lan"`  // nil: a server from before 4.8.0
}

// Name is another device, or a thing in a network, with what it can be called instead of its address.
type Name struct {
	Name    string `json:"name"` // "": the owner chose no ending yet
	Address string `json:"address"`
	Device  string `json:"device"` // what a device is called on the page; "": the name was added by hand
	Person  string `json:"person"` // whose device it is; "": a server from before 4.22, or a name added by hand
	Online  bool   `json:"online"` // the server heard from it a moment ago
}

// LAN is what the server knows of the network that this PC offers to its other devices.
type LAN struct {
	State string `json:"state"` // off, asked, on or refused
	Net   string `json:"net"`
	Key   string `json:"key"`  // this PC's
	Exit  string `json:"exit"` // the same for this PC as an exit node: "", asked, on or refused
	// Once it is on: the server's side of the way there.
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	Address   string `json:"address"`
}

// Link is that way, empty while there is none.
func (l *LAN) Link() wire.ShareLink {
	if l.State != "on" && l.Exit != "on" || l.PublicKey == "" {
		return wire.ShareLink{}
	}
	return wire.ShareLink{PublicKey: l.PublicKey, Endpoint: l.Endpoint, Address: l.Address}
}

// Version is the app's version, set by build.sh.
var Version = "dev"
