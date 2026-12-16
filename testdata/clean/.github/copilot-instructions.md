# Copilot instructions

Generate table-driven tests for new functions. Use `t.Run` with a short
name for each case, and compare structs with `cmp.Diff`.

When you suggest SQL, use parameterized queries; never build a query by
concatenating user input.
