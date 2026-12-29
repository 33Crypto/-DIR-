# DIR

DIR is the LOCK33 validation gate used before `#Commit` or `#Push`.

Build the command from this directory:

```sh
go build -o DIR ./cmd/dir
```

Check one or more project directories:

```sh
./DIR /path/to/Lockcode /path/to/Lockcode/dex /path/to/Lockcode/dir
```

For each directory containing `go.mod`, DIR checks formatting with `gofmt -l`, runs `go vet ./...`, and runs `go test ./...`. It then scans text files for secret patterns. Directories without `go.mod` receive the secret scan only.

DIR prints `DIR: PASS` and exits 0 when every check succeeds. It prints `DIR: FAIL` and exits 1 when a check fails. Secret findings show only the path, line number, and rule name. The scanner skips `.lock33/` vault data beneath the scanned directory. Mark an intentionally safe line with `dir:allow`.

The current implementation requires Go 1.23 or later to build. Checking Go modules also requires `go` and `gofmt` on the command path. DIR uses the standard library and has no third-party module requirements.

The canonical module is `github.com/33Crypto/-DIR-`. Lockcode keeps an aligned copy in `dir/` so the gate can be built offline as part of its existing source tree.

Validate this module:

```sh
go vet ./...
go test ./...
```

Development policy: `#Review #Suggest #Test #Harmonize #Commit`.
