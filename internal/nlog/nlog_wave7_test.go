package nlog

import "testing"

// R2-P3-034 out-of-scope item 3 (wave7-t2c): the four NodeLog level
// methods must be nil-receiver safe.
func TestWave7NodeLogNilReceiver(t *testing.T) {
	var nl *NodeLog
	// None of these may panic.
	nl.Debug("d")
	nl.Info("i")
	nl.Warn("w")
	nl.Error("e")
}
