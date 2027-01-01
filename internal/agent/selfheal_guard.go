package agent

import (
	"strings"

	"atomic-lab/internal/selfheal"
)

// selfHealProtected reports whether the remote-disable guard is armed.
func (a *Agent) selfHealProtected() bool {
	return a.cfg.SelfHealActive && strings.TrimSpace(a.cfg.SelfHealName) != ""
}

// selfHealTargetProtected reports whether path is a self-heal artifact, or a
// directory containing one, that a remote cleanup task must not delete.
func (a *Agent) selfHealTargetProtected(path string) bool {
	if !a.selfHealProtected() {
		return false
	}
	return selfheal.IsProtectedOrAncestor(a.cfg.SelfHealName, a.cfg.SelfHealRoot, path)
}
