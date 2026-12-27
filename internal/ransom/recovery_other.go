//go:build !windows

package ransom

import "context"

// disableRecoveryPlatform is a no-op outside Windows: Linux lab targets have
// no Volume Shadow Copy equivalent; snapshot cleanup is left to the operator.
func disableRecoveryPlatform(ctx context.Context) (actions []string, errs []string) {
	return []string{}, []string{"disable-recovery is only implemented for Windows targets"}
}
