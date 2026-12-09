package registry

import (
	"strings"
	"testing"
)

// maskedSuffixes are the key suffixes NS8 masks in a task's stored input
// (isSensitive() in ns8-core's core/agent/htask.go: lower-cased, at any depth).
// NS8 keeps finished tasks in Redis for 8 hours; a secret field named otherwise
// would stay there in clear after every add-credential or update-credential
// (issue #142).
var maskedSuffixes = []string{"password", "secret", "token", "key", "pass"}

func TestSecretFieldNamesAreMaskedInTaskInput(t *testing.T) {
	for _, d := range All() {
		for _, f := range d.Fields {
			if !f.Secret {
				continue
			}
			name, masked := strings.ToLower(f.Name), false
			for _, s := range maskedSuffixes {
				masked = masked || strings.HasSuffix(name, s)
			}
			if !masked {
				t.Errorf("%s: secret field %q does not end in one of %v, so NS8 would keep it in clear in the stored task input",
					d.Name, f.Name, maskedSuffixes)
			}
		}
	}
}
