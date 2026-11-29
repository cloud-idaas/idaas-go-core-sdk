# slog adapter

Requires Go 1.21 for `log/slog`. To use it, copy [adapter.go](adapter.go) into your
application and adjust the package name.

This directory is a development-only nested module, not an independently published package.
Its `v0.0.0` dependency and local `replace` build against the SDK checkout without raising
Core's Go 1.18 minimum. Do not install it with `go get`.

Build checks from the repository root:

```sh
(cd logger/adapters/slog && go test ./...)
```
