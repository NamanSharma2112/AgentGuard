# Working on this repository

This is a Go service. Use these conventions when you change it.

## Build and test

```sh
go build ./...
go test ./...
```

Run the linters before you open a pull request:

```sh
golangci-lint run
```

To install the release tool, download the archive and check it before you
unpack it:

```sh
curl -fsSLo tool.tar.gz https://releases.example.com/tool/v1.4.2/tool.tar.gz
sha256sum --check tool.tar.gz.sha256
```

## Secrets

Never commit credentials. Read them from the environment, for example
`$DATABASE_URL` or `${{ secrets.DEPLOY_TOKEN }}` in CI. If you find a key in
the code, tell the maintainers so it can be rotated.

## Style

- Ignore generated files in `gen/` when you search the code.
- Keep error messages lowercase and without trailing punctuation.
- Comments may be in English or Japanese (日本語), and names like "Café"
  and "Zürich" are fine in test data.
- The team emoji in the changelog is 👩‍💻 and it is intentional.
