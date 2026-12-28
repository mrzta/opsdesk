package brand

import (
	"os"
	"strings"
	"testing"
)

// The installer has the same names, or the app would not find what it installed.
func TestTheInstallerHasTheSameNames(t *testing.T) {
	data, err := os.ReadFile("../installer/app.wxs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<Directory Id="INSTALLDIR" Name="` + This.ServiceFolder + `">`, `<File Id="AppExe" Name="` + This.Exe + `"`,
		`<File Id="ServiceExe" Name="` + This.ServiceExe + `"`, `<ServiceInstall Id="ServiceInstall" Name="` + This.Service + `" DisplayName="` + This.Full + `"`,
		`Key="Software\` + This.Registry + `"`, `CurrentVersion\Run" Name="` + This.RunValue + `"`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("not in app.wxs: %s", want)
		}
	}
}
