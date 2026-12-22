# Quickstart

## Abstract

This page is the install, build, and first-use path for `@keetanetwork/asn1-napi-rs`. It records the Makefile targets from the repository Makefile. It also states where the package is published.

## Purpose

Read this page when you clone the repository or when you install the published package. After reading you can install dependencies, build the NAPI addon, lint, test, and run one encode and decode round-trip.

## Install

`package.json` `name` is `@keetanetwork/asn1-napi-rs`. `package.json` `publishConfig.registry` is `https://npm.pkg.github.com`, and each release is then published to npmjs by hand. Root `.npmrc` installs `@keetanetwork` dev dependencies from npmjs; the CI publish job points the scope at GitHub Packages.

```bash
npm install @keetanetwork/asn1-napi-rs
```

Installing from npmjs needs no token. To install from GitHub Packages instead, add a GitHub personal access token to your `~/.npmrc` file.

```
@keetanetwork:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=YOUR_TOKEN
```

`package.json` `engines.node` is `>= 10`.

## Setup and build

The Makefile owns the recipes.

| Target | What you get |
| --- | --- |
| `make node_modules` | `npm clean-install` from `package.json` and `package-lock.json` |
| `make` | `index.js`, `index.d.ts`, and `asn1-napi-rs.node` |
| `make test` | `cargo test`, a type check of the tests, then Vitest |
| `make do-lint` | ESLint with the shared Keeta config, and rustfmt check |

`index.d.ts` may be absent until `make`. The Makefile `index.js` rule generates `index.js` and `index.d.ts`. That rule then appends the `ASN1AnyJS` union to `index.d.ts`.

```bash
make node_modules
make
```

## Test

```bash
make test
```

Vitest tests live under `tests/`, configured by `.vitest.config.mjs`.

```bash
make do-lint
```

## One round-trip

The integer round-trip in `tests/integer.test.ts` encodes a JS number through `JStoASN1`, emits BER through `toBER`, and decodes through `ASN1toJS`.

```ts
import * as lib from '..'

const value = 42
lib.ASN1toJS(lib.JStoASN1(value).toBER())
```

That call returns `BigInt(value)` in `tests/integer.test.ts`. The same file also constructs `ASN1Decoder` from BER bytes and calls `intoInteger`.

The OID round-trip in `tests/object.oid.test.ts` uses the same path with an `ASN1OID` value.

```ts
import * as lib from '..'

const oid: lib.ASN1OID = { type: 'oid', oid: 'sha256' }
lib.ASN1toJS(lib.JStoASN1(oid).toBER())
```
