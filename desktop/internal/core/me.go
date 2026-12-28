package core

// Me is what the server says about this app token: "look", "exit" or "manage".
// "manage" also brings this PC's VPN settings.
type Me struct {
	Device     string   `json:"device"`
	Scope      string   `json:"scope"`
	Exit       string   `json:"exit"`
	Choices    []string `json:"choices"`
	Direct     []string `json:"direct"` // the choices this PC can connect to by itself
	CanSetExit bool     `json:"can_set_exit"`
}

// Version is the app's version, set by build.sh.
var Version = "dev"
