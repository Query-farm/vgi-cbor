<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-cbor</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-cbor/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-cbor/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-cbor/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-cbor?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/cbor/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-cbor</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

Read, write, and explode **CBOR** (RFC 8949) and **MessagePack** in DuckDB with
SQL — and, the part DuckDB can't do natively, **tag-aware structural decoders**
for the security payloads that ride on CBOR: **COSE** (RFC 9052)
signed/encrypted objects, **CWT** (RFC 8392) tokens, **COSE_Key**, and
**WebAuthn / FIDO2 / CTAP2** attestation. Explode tokens into typed columns and
join COSE `x5t`/`x5chain` and WebAuthn `x5c` against your cert tables
(`vgi-x509`) — across millions of rows, at scan time.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/cbor/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'cbor' AS cbor (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-cbor'
);

-- Decode the CBOR array [1,2,3] to JSON.
SELECT cbor.main.to_json(from_hex('83010203')) AS j;

-- Round-trip a JSON array through deterministic CBOR.
SELECT to_hex(cbor.main.from_json('[1,2,3]')) AS h;

-- Structurally decode a COSE_Sign1 and read its algorithm name.
SELECT (
  cbor.main.cose_headers(from_hex('d28443a10126a04044deadbeef'))
).alg AS alg;
```

## Documentation

- **[Orchard: vgi-cbor](https://query.farm/products/orchard/connectors/cbor/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/cbor/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
