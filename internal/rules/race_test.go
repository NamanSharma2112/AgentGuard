//go:build race

package rules

// raceEnabled is true when tests run with -race, which slows code down
// too much for wall-clock budgets to mean anything.
const raceEnabled = true
