package redact

import (
	"strings"
	"testing"
)

func TestSanitizeSecrets(t *testing.T) {
	input := `
Exported from rclone.conf:
"access_token":"ya29.a0AehfTOkgMdaechTkCO5N9HHbvOHeRyNuoYPVZB9L6J7lKsjZqIhCWQ"
"refresh_token":"1//06buNSg5IBxk0CgYIARAAGAYSSQF-L9IrHAocK5LncmBZhdCv0BOng"
ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz
TG=123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw
AGE=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=
-----END OPENSSH PRIVATE KEY-----
Normal code: func main() { fmt.Println("hello world") }
`
	out, findings := SanitizeText(input)
	if !HasCatastrophic(findings) {
		t.Fatal("expected catastrophic findings for age key and PEM key")
	}
	for _, leaked := range []string{
		"ya29.a0Aehf",
		"1//06buNSg",
		"sk-ant-api03-",
		"ghp_123456",
		"123456789:AAHdq",
		"AGE-SECRET-KEY-1QQQ",
		"b3BlbnNzaC1rZXktdjE",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret leaked in sanitized output: %s\noutput:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, `fmt.Println("hello world")`) {
		t.Fatal("ordinary code was damaged")
	}
}
