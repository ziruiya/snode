package main

import (
	"sync/atomic"
	"testing"
)

// F-N-03-09: the generation health flag may flip only once every
// service unit has signalled completed initialisation.
func TestR2P3014GenerationReadinessRequiresAllUnits(t *testing.T) {
	var flag atomic.Bool
	g := newGenerationReadiness(&flag, 3)
	if flag.Load() {
		t.Fatal("ready before any unit signalled")
	}
	g.ready()
	g.ready()
	if flag.Load() {
		t.Fatal("ready before all units signalled")
	}
	g.ready()
	if !flag.Load() {
		t.Fatal("not ready after all units signalled")
	}
	g.ready() // extra signals must be ignored, not corrupt the count
	if !flag.Load() {
		t.Fatal("ready flag lost after an extra signal")
	}
}

func TestR2P3014GenerationReadinessZeroUnits(t *testing.T) {
	var flag atomic.Bool
	newGenerationReadiness(&flag, 0)
	if !flag.Load() {
		t.Fatal("zero-unit generation must be trivially ready")
	}
}

// F-N-03-09: a new generation must not inherit the previous
// generation's readiness while its services are still starting.
func TestR2P3014GenerationReadinessClearsStaleFlag(t *testing.T) {
	var flag atomic.Bool
	flag.Store(true) // previous generation's readiness
	g := newGenerationReadiness(&flag, 1)
	if flag.Load() {
		t.Fatal("stale readiness from previous generation not cleared")
	}
	g.ready()
	if !flag.Load() {
		t.Fatal("not ready after the single unit signalled")
	}
}
