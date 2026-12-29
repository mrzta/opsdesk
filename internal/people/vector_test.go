package people

import (
	"encoding/base64"
	"testing"
)

// The apps have the same proof in their own code: desktop/internal/core/person_test.go and the phone app's PersonTest.kt.
func TestTheAppsProof(t *testing.T) {
	h := Hello{ID: "00112233445566778899aabbccddeeff", Salt: "AAECAwQFBgcICQoLDA0ODw==", Rounds: rounds, Nonce: "c2VydmVyLW5vbmNl"}
	proof, want, err := Prove(" Anna ", "abcd-efgh jkmn-pqrs", "app-nonce-0123456789", h, "trusted")
	text := base64.StdEncoding.EncodeToString
	if err != nil || text(proof) != "RjmPZ2DGygQNznq2pg1MkfgHiKRuSFWOAs4q9OKGcdo=" || text(want) != "L/BU8VMYpmfLk1+Swyw+uqpdHdNh10UNyNYt7kr2tAk=" {
		t.Errorf("%v %s %s", err, text(proof), text(want))
	}
}
