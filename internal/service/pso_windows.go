//go:build windows

package service

import "context"

// runPSOService applies the due staged PSO changes once and stops. It runs
// as the PSO gMSA, demand-start, started by the sync service; like the
// other services it ignores its start arguments.
func runPSOService(o options) error {
	lg := serviceLog(o.root, "pso")
	defer lg.Close()
	o.logf = lg.Printf
	o.guard = newStopGuard(o.root, "pso", lg.Printf)
	return runUnderSCM(PSOServiceName, o.guard, lg.Printf, func(ctx context.Context) error {
		return runPSO(ctx, o)
	})
}
