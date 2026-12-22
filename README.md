# `@keetanetwork/asn1-napi-rs`

[ci_status]: https://github.com/KeetaNetwork/asn1-napi-rs/actions/workflows/CI.yml/badge.svg
[ci]: https://github.com/KeetaNetwork/asn1-napi-rs/actions/workflows/CI.yml
[lint_status]: https://github.com/KeetaNetwork/asn1-napi-rs/actions/workflows/lint.yml/badge.svg
[lint]: https://github.com/KeetaNetwork/asn1-napi-rs/actions/workflows/lint.yml

[![npm version](https://img.shields.io/npm/v/@keetanetwork/asn1-napi-rs.svg)](https://www.npmjs.com/package/@keetanetwork/asn1-napi-rs) [![ci_status]][ci] [![lint_status]][lint]

Fast ASN.1 BER encoding and decoding for Node.js, written in Rust with
[napi-rs](https://github.com/napi-rs/napi-rs). It turns JavaScript values
(bigints, strings, buffers, dates, OIDs, sets, sequences and context tags)
into ASN.1 BER bytes and back. Keeta Network nodes and the
[KeetaNet SDK](https://www.npmjs.com/package/@keetanetwork/keetanet-client)
use it to encode blocks, votes and certificates.

## Features

- **Native speed**: encoding and decoding run in Rust through Node-API, more than
  ten times faster than the JavaScript implementation in the included
  benchmark.
- **Plain JavaScript values in and out**: `JStoASN1` takes a value and
  `ASN1toJS` returns one, with TypeScript types.
- **Typed objects** for the ASN.1 types that have no JavaScript equivalent:
  object identifiers (by name, such as `sha256`, or dotted form), sets,
  printable, IA5, UTF-8 and BMP strings, dates, bit strings and context tags.
- **Strict decoding**: `ASN1toJS` accepts DER only, so each value has one
  encoding, and refuses types it does not support.
- **Big integers** as `bigint`, with `ASN1BigIntToBuffer` and
  `ASN1IntegerToBigInt` helpers.
- **Prebuilt binaries** for Linux x64 and arm64 (glibc and musl) and macOS
  arm64.

## Installation

```bash
npm install @keetanetwork/asn1-napi-rs
```

## Usage

```ts
import { JStoASN1, ASN1toJS } from '@keetanetwork/asn1-napi-rs';

// Encode a sequence to BER bytes
const ber = JStoASN1([
	1n,
	'test',
	{ type: 'oid', oid: 'commonName' },
	{ type: 'set', name: { type: 'oid', oid: 'commonName' }, value: 'test' }
]).toBER();

// Decode BER bytes back to JavaScript values
const value = ASN1toJS(ber);
```

`toBase64()` returns the encoding as base64 instead of bytes.

## Documentation

- [Quickstart](https://github.com/KeetaNetwork/asn1-napi-rs/blob/main/docs/QUICKSTART.md): install, build, test and a first round-trip
- [Architecture](https://github.com/KeetaNetwork/asn1-napi-rs/blob/main/docs/ARCHITECTURE.md): how encode and decode work, and the decisions they keep
- [Overview](https://github.com/KeetaNetwork/asn1-napi-rs/blob/main/docs/README.md) and [Documentation Standard](https://github.com/KeetaNetwork/asn1-napi-rs/blob/main/docs/STANDARD.md)

## Supported platforms

| Target | Platform |
| --- | --- |
| `x86_64-unknown-linux-gnu` | Linux x64 (glibc) |
| `x86_64-unknown-linux-musl` | Linux x64 (musl, Alpine) |
| `aarch64-unknown-linux-gnu` | Linux arm64 (glibc) |
| `aarch64-unknown-linux-musl` | Linux arm64 (musl, Alpine) |
| `aarch64-apple-darwin` | macOS on Apple silicon |

The targets are listed under `napi.triples` in `package.json`.

## Development

Building from source needs [Rust](https://www.rust-lang.org/tools/install)
and Node.js.

```bash
make node_modules   # install dependencies
make                # build index.js, index.d.ts and the .node addon
make test           # cargo test, then the Vitest tests in tests/
make do-lint        # ESLint and rustfmt check
make do-bench       # compare the Rust and TypeScript implementations
```

### Release

Releases are built by GitHub Actions. To release, change the version in
`package.json`, `package-lock.json`, `Cargo.toml` and `Cargo.lock` to the new
[semantic version](https://semver.org) and merge it to `main`. When that push
passes the CI workflow and the version has no tag yet, the workflow packs the
built modules, publishes the package to GitHub Packages, attests the tarball
and creates the GitHub release tagged `releases/v<version>`.

Publishing to npmjs is a manual step after that. Download the tarball from the
GitHub release, so both registries serve the same build, and run:

```bash
npm publish ./keetanetwork-asn1-napi-rs-<version>.tgz --@keetanetwork:registry=https://registry.npmjs.org --access public
```

## Related packages

- [`@keetanetwork/keetanet-client`](https://www.npmjs.com/package/@keetanetwork/keetanet-client): the KeetaNet SDK for Keeta Network
- [`@keetanetwork/anchor`](https://www.npmjs.com/package/@keetanetwork/anchor): the Keeta Network Anchor SDK

## License

See [LICENSE](https://github.com/KeetaNetwork/asn1-napi-rs/blob/main/LICENSE).
