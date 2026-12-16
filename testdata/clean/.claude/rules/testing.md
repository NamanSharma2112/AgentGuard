# Testing

Tests must not reach the network. Use `httptest.NewServer` for HTTP
clients, and `t.TempDir()` for files.

A release artifact's checksum looks like this; keep the full value:

    9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  agent.tar.gz
